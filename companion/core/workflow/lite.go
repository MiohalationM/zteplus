package workflow

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/telnet"
	"zteplus-companion/core/ztecfg"
)

const (
	liteDropbearXZPath      = LiteSSHDir + "/dropbear.xz"
	liteAuthorizedKeysPath  = LiteSSHDir + "/authorized_keys"
	liteHostKeyPath         = LiteSSHDir + "/host_ed25519"
	liteSSHStartPath        = LiteSSHDir + "/start.sh"
	liteSSHStopPath         = LiteSSHDir + "/stop.sh"
	liteMasterStartPath     = LiteDir + "/start.sh"
	liteMasterStopPath      = LiteDir + "/stop.sh"
	liteBinStartPath        = LiteBinDir + "/start.sh"
	liteBinStopPath         = LiteBinDir + "/stop.sh"
	liteStockOwdptsBinPath  = LiteHookDir + "/bin/owdpts"
	liteHookProbePath       = LiteHookMount + "/.zteplus-write-probe"
	liteHookPrevBackupDir   = "/tmp/zteplus-lite-hook.prev"
	liteMasterPrevBackupDir = "/tmp/zteplus-lite-master.prev"
	litePendingPath         = LiteConfigPath + ".pending"
	liteBinMD5Path          = LiteBinaryXZ + ".md5"
	liteDropbearPIDFile     = "/var/run/dropbear-lite.pid"
	liteDropbearWatchFile   = "/var/run/dropbear-lite-watch"
	liteDropbearWaitFile    = "/var/run/dropbear-lite-wait"
	liteDropbearIPFile      = "/var/run/dropbear-lite-ip"
	liteDropbearLockDir     = "/var/run/dropbear-lite.lock"
	liteDaemonPIDFile       = "/var/run/zteplus-lite.pid"
	liteSupPIDFile          = "/var/run/zteplus-lite-sup.pid"
	liteSupScriptPath       = LiteRunDir + "/supervise.sh"
	liteSSHLogFile          = "/var/log/zteplus-lite-ssh.log"
	liteDaemonLogFile       = "/var/log/zteplus-lite.log"
	liteDefaultVersion      = "0.1.0-beta"
	liteMaxXZBytes          = 1_730_150 // 1.65 MiB cap blocks accidental ARM64 zteplus.xz uploads while keeping /status >= 2.50 MiB
	liteMaxRawChunkBytes    = 256
	liteMaxEscChunkBytes    = 512
)

// Test seams for 100% offline unit tests (never dial real routers).
var (
	liteEphemeralServerHook = startEphemeralFileServer
	liteHealthProbeFunc     = defaultProbeLiteHealthHTTP
	liteHealthVersionFunc   = defaultProbeLiteHealthVersion
)

type liteCompanionMeta struct {
	SchemaVersion        int               `json:"schema_version"`
	CreatedAt            string            `json:"created_at"`
	PreExistingSSH       bool              `json:"pre_existing_ssh"`
	OriginalOwdptsEnable string            `json:"original_owdpts_enable,omitempty"`
	OriginalUUEnable     string            `json:"original_uu_enable,omitempty"`
	OriginalSwitches     map[string]string `json:"original_switches,omitempty"`
}

const liteHookVersionContent = LiteHookVersion + "\n"

const liteHookStartScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
exec /bin/sh /status/zteplus-lite/start.sh
`

const liteHookStopScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
exec /bin/sh /status/zteplus-lite/stop.sh
`

const liteMasterStartScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
if [ -x /status/zteplus-lite/ssh/start.sh ]; then
    /bin/sh /status/zteplus-lite/ssh/start.sh
fi
[ ! -e /status/zteplus-lite/config.json.direct ] || exit 0
[ ! -e /status/zteplus-lite/config.json.pending ] || exit 0
if [ -x /status/zteplus-lite/bin/start.sh ]; then
    /bin/sh /status/zteplus-lite/bin/start.sh
fi
`

const liteMasterStopScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
if [ -x /status/zteplus-lite/bin/stop.sh ]; then
    /bin/sh /status/zteplus-lite/bin/stop.sh
fi
if [ -x /status/zteplus-lite/ssh/stop.sh ]; then
    /bin/sh /status/zteplus-lite/ssh/stop.sh
fi
`

const liteFlushFirewallBody = `n=0
while [ "$n" -lt 10 ]; do
    line=$(iptables -t nat -S PREROUTING 2>/dev/null | grep -E -- '-j ZTEPLUS_DNS_REDIR([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A PREROUTING }
    iptables -t nat -D PREROUTING $args 2>/dev/null || break
    n=$((n + 1))
done
iptables -t nat -F ZTEPLUS_DNS_REDIR 2>/dev/null || true
iptables -t nat -X ZTEPLUS_DNS_REDIR 2>/dev/null || true
n=0
while [ "$n" -lt 10 ]; do
    line=$(iptables -t nat -S PREROUTING 2>/dev/null | grep -E -- '-j ZTEPLUS_PROXY_REDIR([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A PREROUTING }
    iptables -t nat -D PREROUTING $args 2>/dev/null || break
    n=$((n + 1))
done
iptables -t nat -F ZTEPLUS_PROXY_REDIR 2>/dev/null || true
iptables -t nat -X ZTEPLUS_PROXY_REDIR 2>/dev/null || true
n=0
while [ "$n" -lt 10 ]; do
    line=$(iptables -t filter -S FORWARD 2>/dev/null | grep -E -- '-j ZTEPLUS_PROXY_GUARD([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A FORWARD }
    iptables -t filter -D FORWARD $args 2>/dev/null || break
    n=$((n + 1))
done
iptables -t filter -F ZTEPLUS_PROXY_GUARD 2>/dev/null || true
iptables -t filter -X ZTEPLUS_PROXY_GUARD 2>/dev/null || true
n=0
while [ "$n" -lt 10 ]; do
    line=$(iptables -t filter -S INPUT 2>/dev/null | grep -E -- '-j ZTEPLUS_LITE_GUARD([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A INPUT }
    iptables -t filter -D INPUT $args 2>/dev/null || break
    n=$((n + 1))
done
iptables -t filter -F ZTEPLUS_LITE_GUARD 2>/dev/null || true
iptables -t filter -X ZTEPLUS_LITE_GUARD 2>/dev/null || true
n=0
while [ "$n" -lt 10 ]; do
    line=$(iptables -t filter -S FORWARD 2>/dev/null | grep -E -- '-j ZTEPLUS_PAUSED([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A FORWARD }
    iptables -t filter -D FORWARD $args 2>/dev/null || break
    n=$((n + 1))
done
iptables -t filter -F ZTEPLUS_PAUSED 2>/dev/null || true
iptables -t filter -X ZTEPLUS_PAUSED 2>/dev/null || true
for parent in INPUT FORWARD; do
    n=0
    while [ "$n" -lt 10 ]; do
        line=$(ip6tables -t filter -S "$parent" 2>/dev/null | grep -E -- '-j ZTEPLUS_DNS6_GUARD([[:space:]]|$)' | sed -n 1p)
        [ -n "$line" ] || break
        args=${line#-A $parent }
        ip6tables -t filter -D "$parent" $args 2>/dev/null || break
        n=$((n + 1))
    done
done
ip6tables -t filter -F ZTEPLUS_DNS6_GUARD 2>/dev/null || true
ip6tables -t filter -X ZTEPLUS_DNS6_GUARD 2>/dev/null || true
n=0
while [ "$n" -lt 10 ]; do
    line=$(ip6tables -t filter -S FORWARD 2>/dev/null | grep -E -- '-j ZTEPLUS_PAUSED([[:space:]]|$)' | sed -n 1p)
    [ -n "$line" ] || break
    args=${line#-A FORWARD }
    ip6tables -t filter -D FORWARD $args 2>/dev/null || break
    n=$((n + 1))
done
ip6tables -t filter -F ZTEPLUS_PAUSED 2>/dev/null || true
ip6tables -t filter -X ZTEPLUS_PAUSED 2>/dev/null || true`

const liteSSHStartScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/status/zteplus-lite/ssh
RUN=/tmp/zteplus-lite/bin
LOG=/var/log/zteplus-lite-ssh.log
R=/var/run/dropbear-lite
PIDFILE=$R.pid; WF=$R-watch; WTF=$R-wait; IPF=$R-ip; LK=$R.lock
rot(){ _target="$1";[ -f "$_target" ]||return 0;set -- $(wc -c < "$_target" 2>/dev/null);case "$1" in ''|*[!0-9]*) ;; *) [ "$1" -gt 65536 ]&&mv -f "$_target" "$_target.1";; esac; }
md5f(){ set -- $(md5sum "$1" 2>/dev/null||/lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null);[ -n "$1" ]&&printf '%s' "$1"; }
isdb(){ p="$1";case "$p" in ''|*[!0-9]*) return 1;; esac;[ "$p" = "$$" ]||[ "$p" = "$PPID" ]&&return 1;[ -r "/proc/$p/cmdline" ]||return 1;a=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null);case "$(printf '%s\n' "$a"|sed -n 1p)" in /tmp/zteplus-lite/bin/dropbear|*/dropbear|dropbear) printf '%s\n' "$a"|grep -Eq '^-P$';return $?;; esac;return 1; }
pst(){ [ -r "/proc/$1/stat" ]||return 0;set -- $(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null);shift 19 2>/dev/null&&printf '%s' "$1"; }
lk(){ n=0;while ! mkdir "$LK" 2>/dev/null;do lp=$(cat "$LK/pid" 2>/dev/null);case "$lp" in ''|*[!0-9]*) ;; *) [ -d /proc ]&&[ ! -d "/proc/$lp" ]&&rm -rf "$LK" 2>/dev/null;; esac;n=$((n+1));[ "$n" -ge 10 ]&&return 1;sleep 1;done;echo "$$">"$LK/pid" 2>/dev/null; }
ulk(){ rm -rf "$LK" 2>/dev/null; }
chk(){ [ "$(cat "$WF" 2>/dev/null)" = "$1" ]&&[ -x "$RUN/dropbear" ]&&[ -s "$BASE/authorized_keys" ]; }
stpl(){ [ -r "$PIDFILE" ]&&{ pid=$(cat "$PIDFILE" 2>/dev/null);isdb "$pid"&&{ s=$(pst "$pid");kill "$pid" 2>/dev/null;w=0;while [ "$w" -lt 5 ]&&isdb "$pid";do c=$(pst "$pid");[ -n "$s" ]&&[ -n "$c" ]&&[ "$c" != "$s" ]&&break;sleep 1;w=$((w+1));done;isdb "$pid"&&{ c=$(pst "$pid");[ -z "$s" ]||[ -z "$c" ]||[ "$c" = "$s" ]&&{ kill -9 "$pid" 2>/dev/null;sleep 1; }; }; }; };rm -f "$PIDFILE"; }
running(){ [ -r "$PIDFILE" ]&&isdb "$(cat "$PIDFILE" 2>/dev/null)"&&return 0;for pid in $(pgrep -f '[/]tmp/zteplus-lite/bin/dropbear' 2>/dev/null);do isdb "$pid"&&return 0;done;return 1; }
detect_lan_ip() {
 _raw=$({ ifconfig br0 2>/dev/null|sed -n -e 's/.*inet addr:\([0-9][0-9.]*\).*/\1/p' -e 's/.*inet \([0-9][0-9.]*\).*/\1/p'; ip -4 addr show br0 2>/dev/null|sed -n 's/.*inet \([0-9][0-9.]*\)\/.*/\1/p'; })
 _out=""; _n=0
 for _ip in $_raw; do
  case "$_ip" in ""|0.0.0.0|127.*|*[!0-9.]*) continue;; *.*.*.*) ;; *) continue;; esac
  case ",$_out," in *",$_ip,"*) continue;; esac
  _out="${_out:+$_out,}$_ip"; _n=$((_n+1)); [ "$_n" -ge 4 ]&&break
 done
 printf '%s' "$_out"
}
start_dropbear() {
 _lips="$1"; rm -f "$PIDFILE"; echo "$_lips">"$IPF" 2>/dev/null
 set -- "$RUN/dropbear" -r "$BASE/host_ed25519" -D "$BASE"
 _o=$IFS; IFS=,; for _a in $_lips; do [ -n "$_a" ]&&set -- "$@" -p "$_a:22"; done; IFS=$_o
 set -- "$@" -p 127.0.0.1:22 -P "$PIDFILE" -s
 HOME=/root setsid /bin/sh -c 'echo "$$" > "$1"; shift; exec "$@"' _ "$PIDFILE" "$@" </dev/null >/dev/null 2>&1 &
 echo "dropbear: start $_lips:22 (pid $!)"
}
spw(){ echo "$$">"$WF" 2>/dev/null||return 0;setsid /bin/sh "$BASE/start.sh" --watch-lan "$$" "$1" </dev/null >>"$LOG" 2>&1 & }
if [ "$1" = "--watch-lan" ]; then
 TK="$2"; BD="$3"; I=0
 while [ "$I" -lt 72 ]; do
  sleep 5; chk "$TK"||exit 0; C=$(detect_lan_ip)
  [ -n "$C" ]&&{ [ "$C" != "$BD" ]||! running; }&&lk&&{ chk "$TK"&&{ C=$(detect_lan_ip);[ -n "$C" ]&&{ [ "$C" != "$BD" ]||! running; }&&{ echo "[$(date)] rebind $BD->$C">>"$LOG" 2>&1;stpl;start_dropbear "$C">>"$LOG" 2>&1;BD="$C"; }; };ulk; }
  I=$((I+1))
 done
 [ "$(cat "$WF" 2>/dev/null)" = "$TK" ]&&rm -f "$WF"; exit 0
fi
if [ "$1" = "--wait-lan" ]; then
 TK="$2"
 { W=0; LANIP=""
   while [ "$W" -lt 90 ]; do
    [ -n "$TK" ]&&[ "$(cat "$WTF" 2>/dev/null)" != "$TK" ]&&exit 0
    [ -x "$RUN/dropbear" ]&&[ -s "$BASE/authorized_keys" ]||exit 0
    running&&exit 0; LANIP=$(detect_lan_ip); [ -n "$LANIP" ]&&break; W=$((W+1)); sleep 2
   done
   lk&&{ { [ -z "$TK" ]||[ "$(cat "$WTF" 2>/dev/null)" = "$TK" ]; }&&{ [ -x "$RUN/dropbear" ]&&[ -s "$BASE/authorized_keys" ]&&! running&&{ [ -n "$LANIP" ]||{ LANIP=192.168.5.1;echo "dropbear: fallback $LANIP"; };start_dropbear "$LANIP";spw "$LANIP"; };[ -n "$TK" ]&&[ "$(cat "$WTF" 2>/dev/null)" = "$TK" ]&&rm -f "$WTF"; };ulk; }
 } >>"$LOG" 2>&1; exit 0
fi
[ -d /var/log ]||mkdir -p /var/log; mkdir -p "$RUN"; rot "$LOG"
sync_dev_nodes() (
 for s in "$1"/*; do
  [ -e "$s" ]||[ -L "$s" ]||continue; n=${s##*/}; [ "$n" = "pts" ]&&continue; d="$2/$n"
  if [ -d "$s" ]&&[ ! -L "$s" ]; then [ -L "$d" ]&&continue; [ ! -e "$d" ]&&cp -a "$s" "$d" 2>/dev/null||{ [ -d "$d" ]&&sync_dev_nodes "$s" "$d"; }
  elif [ ! -e "$d" ]&&[ ! -L "$d" ]; then cp -a "$s" "$d" 2>/dev/null; fi
 done
)
{
 echo "[$(date)] lite-ssh: begin"
 WM=$(md5f "$BASE/dropbear.xz"); CM=""; [ -r "$RUN/.dropbear.md5" ]&&CM=$(cat "$RUN/.dropbear.md5" 2>/dev/null)
 if [ ! -x "$RUN/dropbear" ]||[ -z "$WM" ]||[ "$CM" != "$WM" ]; then
  xzcat "$BASE/dropbear.xz">"$RUN/dropbear.tmp"&&chmod 0755 "$RUN/dropbear.tmp"&&mv -f "$RUN/dropbear.tmp" "$RUN/dropbear"||exit 1
  [ -n "$WM" ]&&printf '%s\n' "$WM">"$RUN/.dropbear.md5"
 fi
 [ -e "$RUN/dropbearkey" ]||ln -sf dropbear "$RUN/dropbearkey"
 if [ ! -d /dev/pts ]; then
  DEVTMP="/var/run/.zteplus-devtmp-$$"; mkdir -p "$DEVTMP" 2>/dev/null
  if mount -t devtmpfs devtmpfs "$DEVTMP" 2>/dev/null; then sync_dev_nodes /dev "$DEVTMP"; [ -d "$DEVTMP/pts" ]||mkdir -p "$DEVTMP/pts" 2>/dev/null; mount -t devtmpfs devtmpfs /dev 2>/dev/null; umount "$DEVTMP" 2>/dev/null
  else mount -t devtmpfs devtmpfs /dev 2>/dev/null; fi
  rmdir "$DEVTMP" 2>/dev/null; [ -d /dev/pts ]||mkdir -p /dev/pts 2>/dev/null; mount -t devpts devpts /dev/pts 2>/dev/null
 fi
 if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1&&{ [ ! -e /dev/boardcfg ]||[ ! -e /dev/switch_dev ]; }; then
  ORIGROOT="/var/run/.zteplus-origroot-$$"; mkdir -p "$ORIGROOT" 2>/dev/null
  mount -o bind / "$ORIGROOT" 2>/dev/null&&{ [ -d "$ORIGROOT/dev" ]&&sync_dev_nodes "$ORIGROOT/dev" /dev; umount "$ORIGROOT" 2>/dev/null; }
  rmdir "$ORIGROOT" 2>/dev/null
 fi
 chmod 700 "$BASE" 2>/dev/null; chmod 600 "$BASE/authorized_keys" 2>/dev/null
 [ -s "$BASE/host_ed25519" ]||{ "$RUN/dropbearkey" -t ed25519 -f "$BASE/host_ed25519" >/dev/null 2>>"$LOG"&&echo "dropbear: generated host_ed25519"; }
 chmod 600 "$BASE/host_ed25519" 2>/dev/null
 if lk; then
  rm -f "$WTF"
  if running; then
   C=$(detect_lan_ip); O=$(cat "$IPF" 2>/dev/null)
   [ -n "$C" ]&&[ -n "$O" ]&&[ "$O" != "$C" ]&&{ echo "rebind $O->$C";stpl;start_dropbear "$C";spw "$C"; }||echo "already running"
   ulk
  else
   L=$(detect_lan_ip)
   if [ -n "$L" ]; then start_dropbear "$L"; spw "$L"; ulk
   else
    echo "$$">"$WTF" 2>/dev/null; echo "defer wait-lan"; setsid /bin/sh "$BASE/start.sh" --wait-lan "$$" </dev/null >>"$LOG" 2>&1 & ulk
   fi
  fi
 else echo "lock busy"; fi
} >>"$LOG" 2>&1
exit 0
`

const liteSSHStopScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
R=/var/run/dropbear-lite; PIDFILE=$R.pid; LK=$R.lock
n=0;while ! mkdir "$LK" 2>/dev/null;do lp=$(cat "$LK/pid" 2>/dev/null);case "$lp" in ''|*[!0-9]*) ;; *) [ -d /proc ]&&[ ! -d "/proc/$lp" ]&&rm -rf "$LK" 2>/dev/null;; esac;n=$((n+1));[ "$n" -ge 10 ]&&break;sleep 1;done
echo "$$">"$LK/pid" 2>/dev/null;rm -f $R-watch $R-wait $R-ip
isdb(){ p="$1";m="$2";case "$p" in ''|*[!0-9]*) return 1;; esac;[ "$p" = "$$" ]||[ "$p" = "$PPID" ]&&return 1;[ -r "/proc/$p/cmdline" ]||return 1;a=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null|sed -n 1p);[ "$m" = "pidfile" ]&&{ case "$a" in /tmp/zteplus-lite/bin/dropbear|*/dropbear|dropbear) return 0;; esac;return 1; };case "$a" in /tmp/zteplus-lite/bin/dropbear) return 0;; esac;return 1; }
sig(){ s="$1";[ -r "$PIDFILE" ]&&{ p=$(cat "$PIDFILE" 2>/dev/null);isdb "$p" pidfile&&kill "$s" "$p" 2>/dev/null||true; };for p in $(pgrep -f '[/]tmp/zteplus-lite/bin/dropbear' 2>/dev/null);do isdb "$p" exact&&kill "$s" "$p" 2>/dev/null||true;done;for d in /proc/[0-9]*;do p=${d#/proc/};isdb "$p" exact&&kill "$s" "$p" 2>/dev/null||true;done; }
sig -TERM;sleep 1;sig -KILL;rm -f "$PIDFILE";rm -rf "$LK" 2>/dev/null
`

const liteBinStartScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/status/zteplus-lite
[ ! -e "$BASE/config.json.direct" ] || { [ "$1" = "--check-candidate" ] && [ -e "$BASE/config.json.pending" ] && [ -s "$BASE/config.json.plugins-disabled" ]; } || exit 1
[ ! -e "$BASE/config.json.pending" ] || [ "$1" = "--check-candidate" ] || exit 1
BIN_DIR="$BASE/bin"
RUN=/tmp/zteplus-lite
LOG=/var/log/zteplus-lite.log
PIDFILE=/var/run/zteplus-lite.pid
SUPPID=/var/run/zteplus-lite-sup.pid
SUP_SCRIPT="$RUN/supervise.sh"

[ -d /var/log ] || mkdir -p /var/log
mkdir -p "$RUN/bin"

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

first_word() {
    set -- $1
    [ -n "$1" ] && printf '%s' "$1"
}

md5_of() {
    line=$(md5sum "$1" 2>/dev/null || /lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null) || return 1
    first_word "$line"
}

is_lite_sup_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    arg1=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 2p)
    case "$arg0" in
        /tmp/zteplus-lite/supervise.sh) return 0 ;;
        /bin/sh|sh|*/sh)
            case "$arg1" in
                /tmp/zteplus-lite/supervise.sh) return 0 ;;
            esac
            ;;
    esac
    return 1
}

is_lite_daemon_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    case "$arg0" in
        /tmp/zteplus-lite/bin/zteplus-lite|*/zteplus-lite|zteplus-lite) return 0 ;;
    esac
    return 1
}

if [ -r "$SUPPID" ]; then
    pid=$(cat "$SUPPID" 2>/dev/null)
    is_lite_sup_pid "$pid" && exit 0
fi
for pid in $(pgrep -f '[/]tmp/zteplus-lite/supervise.sh' 2>/dev/null); do
    is_lite_sup_pid "$pid" && exit 0
done
if [ -r "$PIDFILE" ]; then
    pid=$(cat "$PIDFILE" 2>/dev/null)
    is_lite_daemon_pid "$pid" && exit 0
fi
for pid in $(pgrep -f '[/]tmp/zteplus-lite/bin/zteplus-lite' 2>/dev/null); do
    is_lite_daemon_pid "$pid" && exit 0
done

WANT_BIN_MD5=""
if [ -r "$BIN_DIR/zteplus-lite.xz.md5" ]; then
    WANT_BIN_MD5=$(first_word "$(cat "$BIN_DIR/zteplus-lite.xz.md5" 2>/dev/null)")
fi
[ -n "$WANT_BIN_MD5" ] || WANT_BIN_MD5=$(md5_of "$BIN_DIR/zteplus-lite.xz")
CUR_BIN_MD5=""
[ -r "$RUN/.zteplus-lite.md5" ] && CUR_BIN_MD5=$(cat "$RUN/.zteplus-lite.md5" 2>/dev/null)
if [ ! -x "$RUN/bin/zteplus-lite" ] || [ -z "$WANT_BIN_MD5" ] || [ "$CUR_BIN_MD5" != "$WANT_BIN_MD5" ]; then
    xzcat "$BIN_DIR/zteplus-lite.xz" > "$RUN/bin/zteplus-lite.tmp" || exit 1
    ELF_HDR=$(hexdump -n 20 -e '20/1 "%02x"' "$RUN/bin/zteplus-lite.tmp" 2>/dev/null)
    case "$ELF_HDR" in
        7f454c460101????????????????????????2800) ;;
        *)
            echo "[$(date)] lite: invalid ELF header ($ELF_HDR), expected ELF32 LE ARM" >>"$LOG" 2>&1
            rm -f "$RUN/bin/zteplus-lite.tmp"
            exit 1
            ;;
    esac
    chmod 0755 "$RUN/bin/zteplus-lite.tmp" && \
        mv -f "$RUN/bin/zteplus-lite.tmp" "$RUN/bin/zteplus-lite" || exit 1
    [ -n "$WANT_BIN_MD5" ] && printf '%s\n' "$WANT_BIN_MD5" > "$RUN/.zteplus-lite.md5"
fi
if [ -f "$BASE/ca-certificates.crt.gz" ]; then
    WANT_CA_MD5=$(md5_of "$BASE/ca-certificates.crt.gz")
    CUR_CA_MD5=""
    [ -r "$RUN/.ca.md5" ] && CUR_CA_MD5=$(cat "$RUN/.ca.md5" 2>/dev/null)
    if [ ! -s "$RUN/ca-certificates.crt" ] || [ -z "$WANT_CA_MD5" ] || [ "$CUR_CA_MD5" != "$WANT_CA_MD5" ]; then
        if gunzip -c "$BASE/ca-certificates.crt.gz" > "$RUN/ca-certificates.crt.tmp" 2>/dev/null && \
            mv -f "$RUN/ca-certificates.crt.tmp" "$RUN/ca-certificates.crt"; then
            [ -n "$WANT_CA_MD5" ] && printf '%s\n' "$WANT_CA_MD5" > "$RUN/.ca.md5"
        else
            rm -f "$RUN/ca-certificates.crt.tmp"
        fi
    fi
fi

cat > "$SUP_SCRIPT" <<'EOF'
#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
BASE=/status/zteplus-lite
RUN=/tmp/zteplus-lite
LOG=/var/log/zteplus-lite.log
PIDFILE=/var/run/zteplus-lite.pid
SUPPID=/var/run/zteplus-lite-sup.pid
CHILD=""
STOPPING=0
RESTARTS=0

mono_sec() {
    if [ -r /proc/uptime ]; then
        _up=$(cat /proc/uptime 2>/dev/null)
        set -- $_up
        _up=${1%%.*}
        case "$_up" in
            ''|*[!0-9]*) ;;
            *) printf '%s' "$_up"; return 0 ;;
        esac
    fi
    _d=$(date +%s 2>/dev/null || echo 0)
    case "$_d" in ''|*[!0-9]*) _d=0 ;; esac
    printf '%s' "$_d"
}

WIN_START=$(mono_sec)

cleanup_fw() {
` + liteFlushFirewallBody + `
}

on_term() {
    STOPPING=1
    if [ -n "$CHILD" ]; then
        kill -TERM "$CHILD" 2>/dev/null || true
        wait "$CHILD" 2>/dev/null || true
    fi
    rm -f "$PIDFILE" "$SUPPID"
    cleanup_fw
    exit 0
}
trap on_term TERM INT

echo "$$" > "$SUPPID"
while [ "$STOPPING" -eq 0 ]; do
    if [ -f "$LOG" ]; then
        _lsz=$(wc -c < "$LOG" 2>/dev/null)
        set -- $_lsz
        case "$1" in
            ''|*[!0-9]*) ;;
            *) [ "$1" -gt 65536 ] && mv -f "$LOG" "$LOG.1" ;;
        esac
    fi
    GOMEMLIMIT=20MiB GOGC=50 "$RUN/bin/zteplus-lite" \
        --config "$BASE/config.json" --run-dir "$RUN" </dev/null >>"$LOG" 2>&1 &
    CHILD=$!
    echo "$CHILD" > "$PIDFILE"
    wait "$CHILD"
    RC=$?
    CHILD=""
    rm -f "$PIDFILE"
    if [ "$STOPPING" -ne 0 ]; then
        break
    fi
    cleanup_fw
    [ ! -e "$BASE/config.json.pending" ] || break
    [ ! -e "$BASE/config.json.direct" ] || break
    echo "[$(date)] lite-sup: zteplus-lite exited rc=$RC, fail-open DNS chains cleared" >>"$LOG" 2>&1
    NOW=$(mono_sec)
    case "$NOW" in ''|*[!0-9]*) NOW=0 ;; esac
    case "$WIN_START" in ''|*[!0-9]*) WIN_START=0 ;; esac
    if [ "$NOW" -gt 0 ]; then
        if [ "$WIN_START" -le 0 ]; then
            WIN_START=$NOW
        elif [ $((NOW - WIN_START)) -ge 180 ]; then
            WIN_START=$NOW
            RESTARTS=0
        fi
    fi
    RESTARTS=$((RESTARTS + 1))
    if [ "$RESTARTS" -gt 5 ]; then
        echo "[$(date)] lite-sup: exceeded 5 restarts in 180s window, staying fail-open" >>"$LOG" 2>&1
        rm -f "$SUPPID"
        exit 1
    fi
    case "$RESTARTS" in
        1) sleep 2 ;;
        2) sleep 5 ;;
        3) sleep 15 ;;
        *) sleep 30 ;;
    esac
    [ "$STOPPING" -eq 0 ] || break
    [ ! -e "$BASE/config.json.pending" ] || break
    [ ! -e "$BASE/config.json.direct" ] || break
done
rm -f "$SUPPID"
cleanup_fw
exit 0
EOF
chmod 0755 "$SUP_SCRIPT" || exit 1
rm -f "$PIDFILE" "$SUPPID"
setsid /bin/sh -c 'echo "$$" > "$1"; shift; exec "$@"' _ "$SUPPID" /bin/sh "$SUP_SCRIPT" </dev/null >/dev/null 2>&1 &
`

const liteBinStopScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
PIDFILE=/var/run/zteplus-lite.pid
SUPPID=/var/run/zteplus-lite-sup.pid

is_lite_sup_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    arg1=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 2p)
    case "$arg0" in
        /tmp/zteplus-lite/supervise.sh) return 0 ;;
        /bin/sh|sh|*/sh)
            case "$arg1" in
                /tmp/zteplus-lite/supervise.sh) return 0 ;;
            esac
            ;;
    esac
    return 1
}

is_lite_daemon_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    case "$arg0" in
        /tmp/zteplus-lite/bin/zteplus-lite|*/zteplus-lite|zteplus-lite) return 0 ;;
    esac
    return 1
}

signal_lite_sup() {
    sig="$1"
    if [ -r "$SUPPID" ]; then
        pid=$(cat "$SUPPID" 2>/dev/null)
        is_lite_sup_pid "$pid" && kill "$sig" "$pid" 2>/dev/null || true
    fi
    for pid in $(pgrep -f '[/]tmp/zteplus-lite/supervise.sh' 2>/dev/null); do
        is_lite_sup_pid "$pid" && kill "$sig" "$pid" 2>/dev/null || true
    done
}

signal_lite_daemon() {
    sig="$1"
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        is_lite_daemon_pid "$pid" && kill "$sig" "$pid" 2>/dev/null || true
    fi
    for pid in $(pgrep -f '[/]tmp/zteplus-lite/bin/zteplus-lite' 2>/dev/null); do
        is_lite_daemon_pid "$pid" && kill "$sig" "$pid" 2>/dev/null || true
    done
    killall "$sig" zteplus-lite 2>/dev/null || true
}

signal_lite_sup -TERM
signal_lite_daemon -TERM
sleep 2
signal_lite_sup -KILL
signal_lite_daemon -KILL
rm -f "$SUPPID" "$PIDFILE"
` + liteFlushFirewallBody + "\n"

func liteMD5Hex(data []byte) string {
	sum := md5.Sum(data)
	return hex.EncodeToString(sum[:])
}

func gzipBytes(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(data); err != nil {
		_ = zw.Close()
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func isValidXZ(data []byte) bool {
	return len(data) >= 6 &&
		data[0] == 0xfd && data[1] == 0x37 && data[2] == 0x7a &&
		data[3] == 0x58 && data[4] == 0x5a && data[5] == 0x00
}

func validateLiteXZ(data []byte, source string) error {
	if !isValidXZ(data) {
		return fmt.Errorf("%w: %s 不是有效的 XZ 文件", ErrLocalPackageValidation, source)
	}
	if len(data) < 12 || data[7] != 0x01 {
		return fmt.Errorf("%w: %s 不是 CRC32 校验的 XZ 流（E2631 内置 xzcat 仅支持 --check=crc32，header byte 7=0x01）", ErrLocalPackageValidation, source)
	}
	if len(data) > liteMaxXZBytes {
		return fmt.Errorf("%w: %s 体积 %s 超过 ZTEPlus-Lite 上限 %s（可能误传了 ARM64 zteplus.xz）",
			ErrLocalPackageValidation, source, humanBytes(int64(len(data))), humanBytes(liteMaxXZBytes))
	}
	return nil
}

func liteBinStartScriptFor(profile ztecfg.DeviceProfile) string {
	if profile.StaticDropbearARM64 {
		s := strings.Replace(
			liteBinStartScript,
			"7f454c460101????????????????????????2800",
			"7f454c460201????????????????????????b700",
			1,
		)
		s = strings.Replace(
			s,
			"expected ELF32 LE ARM",
			"expected ELF64 LE AArch64",
			1,
		)
		return strings.Replace(
			s,
			"GOMEMLIMIT=20MiB",
			"GOMEMLIMIT=28MiB",
			1,
		)
	}
	return liteBinStartScript
}

func verifyRemoteLiteARM5ELF(ctx context.Context, tr Transport, xzPath string) error {
	return verifyRemoteLiteELF(ctx, tr, ztecfg.DeviceProfile{LitePlatform: true}, xzPath)
}

func verifyRemoteLiteELF(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile, xzPath string) error {
	cmd := fmt.Sprintf("xzcat %s 2>/dev/null | hexdump -n 20 -e '20/1 \"%%02x\"'", shellQuote(xzPath))
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("workflow: 校验 Lite 二进制 ELF 头失败: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("workflow: 解压校验 Lite 二进制 ELF 头失败（rc=%d）", code)
	}
	hdr := strings.ToLower(strings.Join(strings.Fields(out), ""))
	if profile.StaticDropbearARM64 {
		if len(hdr) < 40 || !strings.HasPrefix(hdr, "7f454c460201") || hdr[36:40] != "b700" {
			return fmt.Errorf("workflow: ZTEPlus-Lite 产物不是有效的 ELF64 LE AArch64 二进制（ELF 头 %q，可能误传了 ARMv5 版本），已中止并回滚", truncate(hdr, 24))
		}
		return nil
	}
	if len(hdr) < 40 || !strings.HasPrefix(hdr, "7f454c460101") || hdr[36:40] != "2800" {
		return fmt.Errorf("workflow: ZTEPlus-Lite 产物不是有效的 ELF32 LE ARM 二进制（ELF 头 %q，可能误传了 ARM64 版本），已中止并回滚", truncate(hdr, 24))
	}
	return nil
}

// liteSSHFlashPeak budgets on-flash peak bytes on /status for Lite SSH deployment,
// including transient .tmp upload headroom for dropbear.xz and host key/metadata.
func liteSSHFlashPeak(dropbearXZLen, authLen int64) int64 {
	if authLen < 1024 {
		authLen = 1024
	}
	return dropbearXZLen*2 +
		authLen +
		int64(len(liteSSHStartScript)+len(liteSSHStopScript)+len(liteMasterStartScript)+len(liteMasterStopScript)) +
		64*1024
}

// liteSSHSteadyState budgets steady-state on-flash bytes on /status for Lite
// SSH after transient .tmp upload files have been removed (1x dropbear.xz +
// authorized_keys + scripts + 16 KiB overhead for host key, meta, and JFFS2).
func liteSSHSteadyState(dropbearXZLen, authLen int64) int64 {
	if authLen < 1024 {
		authLen = 1024
	}
	return dropbearXZLen +
		authLen +
		int64(len(liteSSHStartScript)+len(liteSSHStopScript)+len(liteMasterStartScript)+len(liteMasterStopScript)) +
		16*1024
}

// liteInstallFlashPeak budgets on-flash peak bytes on /status for ZTEPlus-Lite.
// Reserve the complete new binary while the old file remains on flash.
// Existing free space already excludes all currently allocated files.
func liteInstallFlashPeak(liteXZLen, caPeakBytes, adsGZLen int64) int64 {
	return liteXZLen + caPeakBytes + adsGZLen*2 + 64*1024
}

// A failed or interrupted transfer must not truncate the active file.
// SSH UploadBytes verifies the .tmp file before a same-filesystem rename.
func stageAndInstallLiteBinary(ctx context.Context, tr Transport, data []byte) error {
	return stageAndInstallLiteBinaryFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}), data)
}

func stageAndInstallLiteBinaryFor(ctx context.Context, tr Transport, l liteLayout, data []byte) error {
	return liteCheckedUploadFor(ctx, tr, l, l.BinaryXZ, data, 0644)
}

func startEphemeralFileServer(host string, data []byte) (string, func(), error) {
	targetHost := strings.TrimSpace(host)
	if targetHost == "" {
		return "", nil, errors.New("workflow: empty router host for HTTP pull")
	}
	udpConn, err := net.DialTimeout("udp", net.JoinHostPort(targetHost, "80"), 2*time.Second)
	if err != nil {
		return "", nil, fmt.Errorf("workflow: 无法探测本机出口网卡 IP: %w", err)
	}
	localAddr, _ := udpConn.LocalAddr().(*net.UDPAddr)
	_ = udpConn.Close()
	if localAddr == nil || localAddr.IP == nil || localAddr.IP.IsUnspecified() {
		return "", nil, errors.New("workflow: 无法确定面向路由器的本机 IP")
	}
	token, err := randomHex(16)
	if err != nil {
		return "", nil, err
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(localAddr.IP.String(), "0"))
	if err != nil {
		return "", nil, err
	}
	expectedPath := "/" + token
	payload := append([]byte(nil), data...)
	mux := http.NewServeMux()
	mux.HandleFunc(expectedPath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		_, _ = w.Write(payload)
	})
	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	var once sync.Once
	closeFn := func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_ = srv.Shutdown(ctx)
			_ = ln.Close()
		})
	}
	url := "http://" + ln.Addr().String() + expectedPath
	return url, closeFn, nil
}

// formatLitePrintfChunks encodes arbitrary bytes into POSIX printf format
// strings safe for single-quoted shell commands on legacy BusyBox v1.17.2
// telnetd (which lacks base64 and enforces ~1 KiB line buffers).
func formatLitePrintfChunks(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	var (
		chunks []string
		buf    strings.Builder
		rawCnt int
	)
	flush := func() {
		if buf.Len() > 0 {
			chunks = append(chunks, buf.String())
			buf.Reset()
			rawCnt = 0
		}
	}
	for _, b := range data {
		var token string
		switch {
		case (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '/' || b == '_' || b == ':' || b == '=' || b == ',' || b == '+' || b == '@':
			token = string(b)
		case b == '%':
			token = "%%"
		default:
			token = fmt.Sprintf("\\%03o", b)
		}
		if rawCnt >= liteMaxRawChunkBytes || buf.Len()+len(token) > liteMaxEscChunkBytes {
			flush()
		}
		buf.WriteString(token)
		rawCnt++
	}
	flush()
	return chunks
}

var errRemoteMD5Unavailable = errors.New("remote md5sum unavailable")

func verifyRemoteMD5(ctx context.Context, tr Transport, remotePath, wantMD5 string) error {
	return verifyRemoteMD5WithBusyBox(ctx, tr, remotePath, wantMD5, BusyBox)
}

type timeoutRunner interface {
	RunWithTimeout(ctx context.Context, command string, timeout time.Duration) (stdout, stderr string, code int, err error)
}

const (
	liteTelnetWriteTimeout = 25 * time.Second
	liteTelnetCurlTimeout  = 15 * time.Second
	liteCurlConnectSeconds = 3
	liteCurlMaxSeconds     = 8
	// Minimum free headroom required on /owdptsplugin/bin (mtd10, 640 KiB JFFS2)
	// before writing the < 1 KiB owdpts autostart hook (.version / start.sh / stop.sh).
	liteHookMinFreeBytes = 8 * 1024
)

func remoteErrDetail(out, errOut string) string {
	raw := strings.TrimSpace(errOut)
	if raw == "" {
		raw = strings.TrimSpace(out)
	}
	snippet := telnet.SanitizeRemoteHint(Redact(raw))
	if snippet == "" {
		return ""
	}
	return "：" + snippet
}

func isRemoteNoSpaceError(out, errOut string) bool {
	low := strings.ToLower(out + "\n" + errOut)
	return strings.Contains(low, "no space left on device") || strings.Contains(low, "enospc")
}

func isRemoteDiskWriteError(out, errOut string) bool {
	low := strings.ToLower(out + "\n" + errOut)
	return isRemoteNoSpaceError(out, errOut) ||
		strings.Contains(low, "read-only file system") ||
		strings.Contains(low, "permission denied") ||
		strings.Contains(low, "i/o error") ||
		strings.Contains(low, "input/output error") ||
		strings.Contains(low, "failed to create") ||
		strings.Contains(low, "failed writing body") ||
		strings.Contains(low, "failure writing output")
}

func stopStockOwdptsBody() string {
	// Match only the stock Wanchen (owdpts) binary by argv[0] so stock
	// owdplugind (the plugin manager daemon) is never signalled.
	return `k(){ h=0; for p in /proc/[0-9]*; do i=${p#/proc/}; [ "$i" = "$$" ]||[ "$i" = "$PPID" ]&&continue; [ -r "$p/cmdline" ]||continue; case "$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null|sed -n 1p)" in /owdptsplugin/bin/owdpts/bin/owdpts|*/owdpts/bin/owdpts|owdpts) kill "$1" "$i" 2>/dev/null&&h=1||:;; esac; done; return $h; }; if ! k -TERM; then sleep 1; k -KILL; fi; true`
}

func backupLiteHookDirCmd() string {
	tmp := liteHookPrevBackupDir + ".tmp"
	return fmt.Sprintf(
		"if [ -d %s ]; then exit 0; fi; if [ -d %s ]; then rm -rf %s && cp -a %s %s && mv %s %s || { rc=$?; rm -rf %s; exit $rc; }; fi",
		liteHookPrevBackupDir, LiteHookDir, tmp, LiteHookDir, tmp, tmp, liteHookPrevBackupDir, tmp,
	)
}

func restoreLiteHookDirCmd() string {
	return fmt.Sprintf(
		"if [ -d %s ]; then rm -rf %s && cp -a %s %s && rm -rf %s && sync; fi",
		liteHookPrevBackupDir, LiteHookDir, liteHookPrevBackupDir, LiteHookDir, liteHookPrevBackupDir,
	)
}

func backupLiteMasterScriptsCmd() string {
	return fmt.Sprintf(
		"rm -rf %s && mkdir -p %s && { if [ -e %s ]; then cp -a %s %s/start.sh; else : > %s/start.sh.absent; fi; } && { if [ -e %s ]; then cp -a %s %s/stop.sh; else : > %s/stop.sh.absent; fi; }",
		liteMasterPrevBackupDir, liteMasterPrevBackupDir,
		shellQuote(liteMasterStartPath), shellQuote(liteMasterStartPath), liteMasterPrevBackupDir, liteMasterPrevBackupDir,
		shellQuote(liteMasterStopPath), shellQuote(liteMasterStopPath), liteMasterPrevBackupDir, liteMasterPrevBackupDir,
	)
}

func restoreLiteMasterScriptsCmd() string {
	return fmt.Sprintf(
		"if [ -d %s ]; then { if [ -e %s/start.sh ]; then rm -f %s && cp -a %s/start.sh %s; elif [ -e %s/start.sh.absent ]; then rm -f %s; else exit 2; fi; } && { if [ -e %s/stop.sh ]; then rm -f %s && cp -a %s/stop.sh %s; elif [ -e %s/stop.sh.absent ]; then rm -f %s; else exit 2; fi; } && rm -rf %s && sync; else exit 2; fi",
		liteMasterPrevBackupDir,
		liteMasterPrevBackupDir, shellQuote(liteMasterStartPath), liteMasterPrevBackupDir, shellQuote(liteMasterStartPath), liteMasterPrevBackupDir, shellQuote(liteMasterStartPath),
		liteMasterPrevBackupDir, shellQuote(liteMasterStopPath), liteMasterPrevBackupDir, shellQuote(liteMasterStopPath), liteMasterPrevBackupDir, shellQuote(liteMasterStopPath),
		liteMasterPrevBackupDir,
	)
}

func backupLiteHookDir(ctx context.Context, tr Transport) error {
	out, errOut, code, err := runWithMinTimeout(ctx, tr, backupLiteHookDirCmd(), liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("workflow: 无法将原 %s 暂存到内存，拒绝清理或覆盖（rc=%d%s）",
			LiteHookDir, code, remoteErrDetail(out, errOut))
	}
	return nil
}

func restoreLiteHookDir(ctx context.Context, tr Transport) error {
	out, errOut, code, err := runWithMinTimeout(ctx, tr, restoreLiteHookDirCmd(), liteTelnetWriteTimeout)
	if err != nil {
		return fmt.Errorf("回滚原厂挂钩目录 %s 失败（原厂玩辰插件可能需要重新恢复）: %w", LiteHookDir, err)
	}
	if code != 0 {
		return fmt.Errorf("回滚原厂挂钩目录 %s 失败（rc=%d%s，原厂玩辰插件可能需要重新恢复）",
			LiteHookDir, code, remoteErrDetail(out, errOut))
	}
	return nil
}

func clearLiteHookBackupCmd() string {
	tmp := liteHookPrevBackupDir + ".tmp"
	return fmt.Sprintf("rm -rf %s %s && test ! -e %s && test ! -e %s", liteHookPrevBackupDir, tmp, liteHookPrevBackupDir, tmp)
}

func clearLiteHookBackupStrict(ctx context.Context, tr Transport) error {
	out, errOut, code, err := runWithMinTimeout(ctx, tr, clearLiteHookBackupCmd(), liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("workflow: 无法清理残留的挂钩临时快照 %s，已中止部署（rc=%d%s）",
			liteHookPrevBackupDir, code, remoteErrDetail(out, errOut))
	}
	return nil
}

func clearLiteHookBackup(ctx context.Context, tr Transport) {
	_, _, _, _ = runWithMinTimeout(ctx, tr, "rm -rf "+liteHookPrevBackupDir+" "+liteHookPrevBackupDir+".tmp", liteTelnetWriteTimeout)
}

// liteHookSnapshot tracks whether LiteHookDir already existed before this
// deploy began and whether a fresh tmpfs backup was actually created in this
// deploy. Keeping both flags across Telnet retries prevents a fresh install
// from snapshotting its own half-written retry state and prevents rollback from
// deleting a pre-existing hook dir (or restoring an unrelated stale snapshot).
type liteHookSnapshot struct {
	dirExisted bool
	taken      bool
}

func (s *liteHookSnapshot) ensureBackedUp(ctx context.Context, tr Transport) error {
	if s == nil {
		return backupLiteHookDir(ctx, tr)
	}
	if !s.dirExisted || s.taken {
		return nil
	}
	if err := backupLiteHookDir(ctx, tr); err != nil {
		return err
	}
	s.taken = true
	return nil
}

func (s *liteHookSnapshot) restoreIfTaken(ctx context.Context, tr Transport) error {
	if s != nil && !s.taken {
		return nil
	}
	if err := restoreLiteHookDir(ctx, tr); err != nil {
		return err
	}
	if s != nil {
		s.taken = false
	}
	return nil
}

// reclaimStockOwdptsPayload snapshots the stock owdpts hook directory to tmpfs
// (once per deploy), stops any running stock Wanchen (owdpts) process, and
// removes its ~283 KiB binary (/owdptsplugin/bin/owdpts/bin/owdpts) from the
// 640 KiB mtd10 JFFS2 partition. On deploy failure, restoreLiteHookDir rolls
// the full directory (including binary, start.sh, and .version) back intact.
func reclaimStockOwdptsPayload(ctx context.Context, tr Transport, emit ProgressFunc) (bool, error) {
	return reclaimStockOwdptsPayloadWithSnapshot(ctx, tr, emit, nil)
}

func reclaimStockOwdptsPayloadWithSnapshot(ctx context.Context, tr Transport, emit ProgressFunc, snap *liteHookSnapshot) (bool, error) {
	exists, err := remoteFileExists(ctx, tr, liteStockOwdptsBinPath)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}
	if err := snap.ensureBackedUp(ctx, tr); err != nil {
		return false, err
	}
	if emit != nil {
		Emit(emit, StepPreflight, TotalSteps, "检测到原厂玩辰插件占用挂钩分区，正在停服并清理以释放空间", liteStockOwdptsBinPath, LevelWarn, 41)
	}
	if _, _, _, stopErr := runWithMinTimeout(ctx, tr, stopStockOwdptsBody(), liteTelnetWriteTimeout); stopErr != nil {
		return false, stopErr
	}
	out, errOut, code, err := runWithMinTimeout(ctx, tr, "rm -f "+shellQuote(liteStockOwdptsBinPath)+" && sync", liteTelnetWriteTimeout)
	if err != nil {
		return false, err
	}
	if code != 0 {
		return false, fmt.Errorf("workflow: 清理原厂玩辰二进制 %s 失败（rc=%d%s）",
			liteStockOwdptsBinPath, code, remoteErrDetail(out, errOut))
	}
	return true, nil
}

// probeLiteHookWritable performs a tiny real write+unlink probe on
// /owdptsplugin/bin. On 640 KiB (5 x 128 KiB erase-block) JFFS2 partitions such
// as E2631 mtd10, `df` can still report ~132 KiB available while actual writes
// already fail with ENOSPC once stock owdpts (~283 KiB) consumes the remaining
// non-GC erase blocks.
func probeLiteHookWritable(ctx context.Context, tr Transport, dfFree int64, dfOK bool) error {
	q := shellQuote(liteHookProbePath)
	cmd := fmt.Sprintf("if printf 'zteplus\\n' > %s; then rm -f %s; else rc=$?; rm -f %s 2>/dev/null; exit $rc; fi", q, q, q)
	out, errOut, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code == 0 {
		return nil
	}
	if isRemoteNoSpaceError(out, errOut) {
		if dfOK {
			return fmt.Errorf("%w: 自启挂钩分区 %s 实际试写失败（df 显示剩余 %s，但 JFFS2 可用擦除块已耗尽，请检查原厂插件是否占满该分区，rc=%d%s）",
				ErrFlashFloor, LiteHookMount, humanBytes(dfFree), code, remoteErrDetail(out, errOut))
		}
		return fmt.Errorf("%w: 自启挂钩分区 %s 实际试写失败（JFFS2 可用擦除块不足，rc=%d%s）",
			ErrFlashFloor, LiteHookMount, code, remoteErrDetail(out, errOut))
	}
	return fmt.Errorf("workflow: 自启挂钩分区 %s 试写失败（rc=%d%s）",
		LiteHookMount, code, remoteErrDetail(out, errOut))
}

// preflightLiteHookPartition checks /owdptsplugin/bin mount mode, available
// space, and actual writability before deploying Lite SSH hook files so full or
// read-only mtd10 partitions fail fast with a clear diagnosis even over reused
// LAN Telnet.
func preflightLiteHookPartition(ctx context.Context, tr Transport) error {
	return preflightLiteHookPartitionWithEmit(ctx, tr, nil)
}

func preflightLiteHookPartitionWithEmit(ctx context.Context, tr Transport, emit ProgressFunc) error {
	return preflightLiteHookPartitionWithSnapshot(ctx, tr, emit, nil)
}

func preflightLiteHookPartitionWithSnapshot(ctx context.Context, tr Transport, emit ProgressFunc, snap *liteHookSnapshot) error {
	mountCmd := `awk '$2=="/owdptsplugin/bin"||$2=="/owdptsplugin"||$2=="/"{print $2,$4}' /proc/mounts 2>/dev/null`
	out, _, code, err := runWithMinTimeout(ctx, tr, mountCmd, liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code == 0 {
		mounts := map[string]string{}
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 {
				mounts[fields[0]] = fields[1]
			}
		}
		if opts, ok := mounts[LiteHookMount]; ok {
			wrapped := "," + opts + ","
			if strings.Contains(wrapped, ",ro,") {
				return fmt.Errorf("workflow: 自启挂钩分区 %s 当前为只读挂载（ro），无法写入，请重启路由器后再试", LiteHookMount)
			}
		} else if parentOpts, ok := mounts[path.Dir(LiteHookMount)]; ok {
			wrapped := "," + parentOpts + ","
			if strings.Contains(wrapped, ",ro,") {
				return fmt.Errorf("workflow: 自启挂钩分区 %s 当前为只读挂载（ro），无法写入，请重启路由器后再试", path.Dir(LiteHookMount))
			}
		} else if rootOpts, ok := mounts["/"]; ok && strings.Contains(","+rootOpts+",", ",ro,") {
			return fmt.Errorf("workflow: 自启挂钩分区 %s 未独立挂载且根分区 / 为只读挂载（ro），无法写入，请重启路由器后再试", LiteHookMount)
		}
	}

	checkSpaceAndWrite := func() error {
		free, dfErr := dfBytes(ctx, tr, LiteHookMount)
		dfOK := false
		if dfErr != nil {
			if isRetryableTelnetError(dfErr) || ctx.Err() != nil {
				return dfErr
			}
		} else {
			dfOK = true
			if free < liteHookMinFreeBytes {
				return fmt.Errorf("%w: 自启挂钩分区 %s 剩余空间不足（当前仅剩 %s，写入自启挂钩至少需 %s，请检查该分区是否已被原厂插件占满）",
					ErrFlashFloor, LiteHookMount, humanBytes(free), humanBytes(liteHookMinFreeBytes))
			}
		}
		return probeLiteHookWritable(ctx, tr, free, dfOK)
	}

	checkErr := checkSpaceAndWrite()
	if checkErr == nil {
		return nil
	}
	if errors.Is(checkErr, ErrFlashFloor) {
		reclaimed, rErr := reclaimStockOwdptsPayloadWithSnapshot(ctx, tr, emit, snap)
		if rErr != nil {
			return rErr
		}
		if reclaimed {
			if recheckErr := checkSpaceAndWrite(); recheckErr != nil {
				if isRetryableTelnetError(recheckErr) {
					return recheckErr
				}
				rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
				defer rbCancel()
				if rbErr := snap.restoreIfTaken(rbCtx, tr); rbErr != nil {
					return errors.Join(recheckErr, rbErr)
				}
				return recheckErr
			}
			return nil
		}
	}
	return checkErr
}

type liteHTTPPullStateKey struct{}

type liteHTTPPullState struct {
	disabled atomic.Bool
}

func withLiteHTTPPullState(ctx context.Context) context.Context {
	if ctx != nil {
		if _, ok := ctx.Value(liteHTTPPullStateKey{}).(*liteHTTPPullState); ok {
			return ctx
		}
	}
	return context.WithValue(ctx, liteHTTPPullStateKey{}, &liteHTTPPullState{})
}

func liteHTTPPullDisabled(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	if st, ok := ctx.Value(liteHTTPPullStateKey{}).(*liteHTTPPullState); ok && st != nil {
		return st.disabled.Load()
	}
	return false
}

func disableLiteHTTPPull(ctx context.Context) {
	if ctx == nil {
		return
	}
	if st, ok := ctx.Value(liteHTTPPullStateKey{}).(*liteHTTPPullState); ok && st != nil {
		st.disabled.Store(true)
	}
}

func runWithMinTimeout(ctx context.Context, tr Transport, cmd string, minTimeout time.Duration) (string, string, int, error) {
	if minTimeout > 0 {
		if r, ok := tr.(timeoutRunner); ok {
			return r.RunWithTimeout(ctx, cmd, minTimeout)
		}
	}
	return tr.Run(ctx, cmd)
}

func verifyRemoteMD5WithBusyBox(ctx context.Context, tr Transport, remotePath, wantMD5, fallbackBusyBox string) error {
	q := shellQuote(remotePath)
	out, _, code, err := runWithMinTimeout(ctx, tr, "md5sum "+q+" 2>/dev/null", liteTelnetWriteTimeout)
	if err != nil {
		return err
	}
	if code == 127 && fallbackBusyBox != "" {
		out, _, code, err = runWithMinTimeout(ctx, tr, fallbackBusyBox+" md5sum "+q+" 2>/dev/null", liteTelnetWriteTimeout)
		if err != nil {
			return err
		}
	}
	if code == 127 || code == 126 {
		return fmt.Errorf("workflow: md5sum %s 不可用（rc=%d）: %w", remotePath, code, errRemoteMD5Unavailable)
	}
	if code != 0 {
		return fmt.Errorf("workflow: md5sum %s 失败（rc=%d）", remotePath, code)
	}
	fields := strings.Fields(lastNonEmptyLineLite(out))
	if len(fields) == 0 {
		return fmt.Errorf("workflow: md5sum %s 未返回摘要", remotePath)
	}
	got := strings.ToLower(fields[0])
	if got != strings.ToLower(wantMD5) {
		return fmt.Errorf("workflow: %s MD5 校验不匹配（got %s, want %s）", remotePath, truncate(got, 12), truncate(wantMD5, 12))
	}
	return nil
}

// verifyRemotePayload verifies an uploaded remote file using `md5sum` when
// available (E2631/standard BusyBox or ROM BusyBox fallback on SR6110), and
// when `md5sum` is absent (rc=127, e.g. SR7011 BusyBox v1.17.2) falls back
// without downgrading integrity:
//  1. exact byte length via `wc -c < path`;
//  2. full byte-for-byte `hexdump` readback for files <= 32 KiB;
//  3. full XZ CRC32 stream verification (`xzcat > /dev/null`) + 64-byte header
//     `hexdump` match for `.xz` archives.
func verifyRemotePayload(ctx context.Context, tr Transport, remotePath string, data []byte) error {
	return verifyRemotePayloadWithBusyBox(ctx, tr, remotePath, data, BusyBox)
}

func verifyRemotePayloadWithBusyBox(ctx context.Context, tr Transport, remotePath string, data []byte, fallbackBusyBox string) error {
	err := verifyRemoteMD5WithBusyBox(ctx, tr, remotePath, liteMD5Hex(data), fallbackBusyBox)
	if err == nil || !errors.Is(err, errRemoteMD5Unavailable) {
		return err
	}
	q := shellQuote(remotePath)
	szOut, _, szCode, szErr := runWithMinTimeout(ctx, tr, "wc -c < "+q, liteTelnetWriteTimeout)
	if szErr != nil {
		return szErr
	}
	if szCode != 0 {
		return fmt.Errorf("workflow: 校验 %s 体积失败（rc=%d）", remotePath, szCode)
	}
	szFields := strings.Fields(lastNonEmptyLineLite(szOut))
	if len(szFields) == 0 {
		return fmt.Errorf("workflow: 校验 %s 体积输出为空", remotePath)
	}
	gotSize, parseErr := strconv.ParseInt(szFields[0], 10, 64)
	if parseErr != nil || gotSize != int64(len(data)) {
		return fmt.Errorf("workflow: %s 体积不匹配（got %q, want %d）", remotePath, szFields[0], len(data))
	}
	if len(data) <= 32*1024 {
		if len(data) == 0 {
			return nil
		}
		hexOut, _, hexCode, hexErr := runWithMinTimeout(ctx, tr, "hexdump -v -e '1/1 \"%02x\"' "+q, liteTelnetWriteTimeout)
		if hexErr != nil {
			return hexErr
		}
		if hexCode != 0 {
			return fmt.Errorf("workflow: hexdump 回读校验 %s 失败（rc=%d）", remotePath, hexCode)
		}
		gotHex := strings.ToLower(strings.Join(strings.Fields(hexOut), ""))
		wantHex := hex.EncodeToString(data)
		if gotHex != wantHex {
			return fmt.Errorf("workflow: %s 字节级回读校验不匹配", remotePath)
		}
		return nil
	}
	if isValidXZ(data) {
		if _, _, xzCode, xzErr := runWithMinTimeout(ctx, tr, "xzcat "+q+" >/dev/null", liteTelnetWriteTimeout); xzErr != nil {
			return xzErr
		} else if xzCode != 0 {
			return fmt.Errorf("workflow: %s XZ CRC32 完整性校验失败（rc=%d）", remotePath, xzCode)
		}
		hdrLen := 64
		if len(data) < hdrLen {
			hdrLen = len(data)
		}
		hexOut, _, hexCode, hexErr := runWithMinTimeout(ctx, tr, fmt.Sprintf("hexdump -n %d -v -e '1/1 \"%%02x\"' %s", hdrLen, q), liteTelnetWriteTimeout)
		if hexErr != nil {
			return hexErr
		}
		if hexCode != 0 {
			return fmt.Errorf("workflow: %s 头部回读校验失败（rc=%d）", remotePath, hexCode)
		}
		gotHex := strings.ToLower(strings.Join(strings.Fields(hexOut), ""))
		if gotHex != hex.EncodeToString(data[:hdrLen]) {
			return fmt.Errorf("workflow: %s 头部字节校验不匹配", remotePath)
		}
		return nil
	}
	return fmt.Errorf("workflow: 路由器缺少 md5sum 且 %s 非 XZ 文件，无法完成大文件校验", remotePath)
}

func lastNonEmptyLineLite(s string) string {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(s, "\r\n", "\n"), "\n"), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) != "" {
			return strings.TrimSpace(lines[i])
		}
	}
	return ""
}

func hasROMBusyBoxBase64(ctx context.Context, tr Transport, fallbackBusyBox string, needSHA256 bool) (bool, error) {
	if fallbackBusyBox == "" {
		return false, nil
	}
	var cmd string
	if needSHA256 {
		cmd = fmt.Sprintf(
			"[ -x %s ] && %s base64 </dev/null >/dev/null 2>&1 && %s sha256sum </dev/null >/dev/null 2>&1 && %s awk 'BEGIN{exit 0}' </dev/null >/dev/null 2>&1 && echo yes || echo no",
			fallbackBusyBox, fallbackBusyBox, fallbackBusyBox, fallbackBusyBox,
		)
	} else {
		cmd = fmt.Sprintf(
			"[ -x %s ] && %s base64 </dev/null >/dev/null 2>&1 && echo yes || echo no",
			fallbackBusyBox, fallbackBusyBox,
		)
	}
	out, _, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout)
	if err != nil {
		return false, err
	}
	return code == 0 && lastNonEmptyLineLite(out) == "yes", nil
}

// uploadFileLite uploads data to remotePath safely on Lite firmware (E2631
// BusyBox v1.17.2 without base64/sha256sum, or SR6110 with ROM BusyBox v1.35.0
// under /lxc/lxclower/bin/busybox):
//  1. raw SSH stdin upload via tr.UploadBytes when tr is *sshclient.Client;
//  2. tr.UploadBytes when non-Telnet transport confirms host `base64` exists;
//  3. fast ephemeral local HTTP pull (`curl`) verified with `md5sum` (or ROM BusyBox `md5sum`);
//  4. ROM BusyBox `base64` + `sha256sum` via tr.UploadBytes when available (e.g. SR6110 Telnet);
//  5. firewall-proof POSIX octal-escaped `printf` chunk streaming verified with `md5sum`.
func uploadFileLite(ctx context.Context, tr Transport, host, remotePath string, data []byte, perm uint32) error {
	return uploadFileLiteWithBusyBox(ctx, tr, host, remotePath, data, perm, BusyBox)
}

func uploadFileLiteWithBusyBox(ctx context.Context, tr Transport, host, remotePath string, data []byte, perm uint32, fallbackBusyBox string) error {
	if strings.HasPrefix(remotePath, LiteRoot+"/") {
		if err := liteCheckUploadSpace(ctx, tr, len(data)); err != nil {
			return err
		}
	} else if strings.HasPrefix(remotePath, LitePluginDaemonRoot+"/") {
		if err := liteUploadSpaceCheckFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true, AutostartMode: "plugindaemon"}), len(data)); err != nil {
			return err
		}
	}
	if _, isSSH := tr.(*sshclient.Client); isSSH {
		return tr.UploadBytes(ctx, remotePath, data, perm)
	}
	if _, isTelnet := tr.(*telnet.Client); !isTelnet {
		if out, _, code, err := tr.Run(ctx, "command -v base64 >/dev/null 2>&1 && echo yes || echo no"); err == nil && code == 0 && strings.TrimSpace(out) == "yes" {
			return tr.UploadBytes(ctx, remotePath, data, perm)
		}
	}

	dir := path.Dir(remotePath)
	tmp := remotePath + ".tmp"
	if out, errOut, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+shellQuote(dir), liteTelnetWriteTimeout); err != nil {
		return err
	} else if code != 0 {
		if isRemoteNoSpaceError(out, errOut) {
			return fmt.Errorf("%w: 创建目录 %s 失败（rc=%d%s）", ErrFlashFloor, dir, code, remoteErrDetail(out, errOut))
		}
		return fmt.Errorf("workflow: 创建目录 %s 失败（rc=%d%s）", dir, code, remoteErrDetail(out, errOut))
	}

	cleanupTmpIfAlive := func(err error) error {
		if isRetryableTelnetError(err) {
			return nil
		}
		_, _, _, rmErr := tr.Run(ctx, "rm -f "+shellQuote(tmp))
		return rmErr
	}

	uploaded := false

	// Fast path: one-shot ephemeral HTTP pull from router via curl.
	// Keep curl's --max-time strictly below the Telnet command timeout so a
	// firewall-blocked SYN never triggers a Telnet timeout while curl is still
	// holding the foreground shell. Once pull fails for a batch (e.g. Windows
	// Firewall drops inbound LAN traffic or curl is absent), skip further pull
	// attempts for remaining files in the same batch.
	if !liteHTTPPullDisabled(ctx) && strings.TrimSpace(host) != "" && liteEphemeralServerHook != nil {
		if url, closeFn, srvErr := liteEphemeralServerHook(host, data); srvErr == nil && url != "" {
			curlCmd := fmt.Sprintf("curl -sS --connect-timeout %d --max-time %d -o %s %s",
				liteCurlConnectSeconds, liteCurlMaxSeconds, shellQuote(tmp), shellQuote(url))
			curlOut, curlErrOut, curlCode, curlErr := runWithMinTimeout(ctx, tr, curlCmd, liteTelnetCurlTimeout)
			// Venus BusyBox builds (such as ZXHN E2633) omit curl but ship
			// BusyBox wget. When curl is absent (rc=127), try bounded wget
			// against the still-open ephemeral server before closing it.
			if curlErr == nil && curlCode == 127 {
				wgetCmd := fmt.Sprintf(
					"(wget -q -O %s %s </dev/null >/dev/null 2>&1 & wp=$!; i=0; while kill -0 \"$wp\" 2>/dev/null; do [ \"$i\" -ge %d ] && { kill \"$wp\" 2>/dev/null; sleep 1; kill -9 \"$wp\" 2>/dev/null; exit 124; }; sleep 1; i=$((i+1)); done; wait \"$wp\")",
					shellQuote(tmp), shellQuote(url), liteCurlMaxSeconds,
				)
				curlOut, curlErrOut, curlCode, curlErr = runWithMinTimeout(ctx, tr, wgetCmd, liteTelnetCurlTimeout)
			}
			if closeFn != nil {
				closeFn()
			}
			if curlErr != nil {
				disableLiteHTTPPull(ctx)
				return curlErr
			}
			if curlCode == 0 {
				if vErr := verifyRemotePayloadWithBusyBox(ctx, tr, tmp, data, fallbackBusyBox); vErr == nil {
					uploaded = true
				} else {
					if isRetryableTelnetError(vErr) {
						return vErr
					}
					if rmErr := cleanupTmpIfAlive(vErr); isRetryableTelnetError(rmErr) {
						return rmErr
					}
				}
			} else {
				// curl exit code 23 (CURLE_WRITE_ERROR) with explicit local
				// filesystem errors (ENOSPC/EROFS/EACCES/EIO) is a router disk
				// failure rather than an HTTP reachability issue; surface it
				// directly instead of masking it behind the fallback path.
				if curlCode == 23 && isRemoteDiskWriteError(curlOut, curlErrOut) {
					if rmErr := cleanupTmpIfAlive(nil); isRetryableTelnetError(rmErr) {
						return rmErr
					}
					if isRemoteNoSpaceError(curlOut, curlErrOut) {
						return fmt.Errorf("%w: 写入远端文件 %s 失败（curl rc=%d%s）", ErrFlashFloor, tmp, curlCode, remoteErrDetail(curlOut, curlErrOut))
					}
					return fmt.Errorf("workflow: 写入远端文件 %s 失败（curl rc=%d%s）", tmp, curlCode, remoteErrDetail(curlOut, curlErrOut))
				}
				disableLiteHTTPPull(ctx)
				if rmErr := cleanupTmpIfAlive(nil); isRetryableTelnetError(rmErr) {
					return rmErr
				}
			}
		}
	}

	// Secondary fast path: when ROM BusyBox provides base64 + sha256sum (e.g.
	// SR6110 /lxc/lxclower/bin/busybox), delegate directly to tr.UploadBytes
	// instead of slow octal-escaped printf chunk streaming.
	if !uploaded {
		hasB64, b64Err := hasROMBusyBoxBase64(ctx, tr, fallbackBusyBox, true)
		if b64Err != nil {
			return b64Err
		}
		if hasB64 {
			if err := tr.UploadBytes(ctx, remotePath, data, perm); err != nil {
				if isRemoteNoSpaceError(err.Error(), "") {
					return fmt.Errorf("%w: %w", ErrFlashFloor, err)
				}
				return err
			}
			return nil
		}
	}

	// Firewall-proof fallback: POSIX octal-escaped printf chunk streaming.
	// Use regular built-in `true >` instead of POSIX special built-in `: >`:
	// on BusyBox v1.17.2 ash, a redirection error on `:` aborts the rest of
	// the shell line and skips the Telnet exit-status sentinel.
	if !uploaded {
		if out, errOut, code, err := runWithMinTimeout(ctx, tr, "true > "+shellQuote(tmp), liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			if isRemoteNoSpaceError(out, errOut) {
				return fmt.Errorf("%w: 初始化临时文件 %s 失败（rc=%d%s）", ErrFlashFloor, tmp, code, remoteErrDetail(out, errOut))
			}
			return fmt.Errorf("workflow: 初始化临时文件 %s 失败（rc=%d%s）", tmp, code, remoteErrDetail(out, errOut))
		}
		for _, chunk := range formatLitePrintfChunks(data) {
			cmd := fmt.Sprintf("printf '%s' >> %s", chunk, shellQuote(tmp))
			if out, errOut, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout); err != nil {
				_ = cleanupTmpIfAlive(err)
				return err
			} else if code != 0 {
				_ = cleanupTmpIfAlive(nil)
				if isRemoteNoSpaceError(out, errOut) {
					return fmt.Errorf("%w: printf 写入 %s 失败（rc=%d%s）", ErrFlashFloor, tmp, code, remoteErrDetail(out, errOut))
				}
				return fmt.Errorf("workflow: printf 写入 %s 失败（rc=%d%s）", tmp, code, remoteErrDetail(out, errOut))
			}
		}
		if err := verifyRemotePayloadWithBusyBox(ctx, tr, tmp, data, fallbackBusyBox); err != nil {
			_ = cleanupTmpIfAlive(err)
			return err
		}
	}

	if perm != 0 {
		if out, errOut, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf("chmod %04o %s", perm, shellQuote(tmp)), liteTelnetWriteTimeout); err != nil {
			_ = cleanupTmpIfAlive(err)
			return err
		} else if code != 0 {
			_ = cleanupTmpIfAlive(nil)
			return fmt.Errorf("workflow: chmod %s 失败（rc=%d%s）", tmp, code, remoteErrDetail(out, errOut))
		}
	}
	if out, errOut, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf("mv -f %s %s", shellQuote(tmp), shellQuote(remotePath)), liteTelnetWriteTimeout); err != nil {
		_ = cleanupTmpIfAlive(err)
		return err
	} else if code != 0 {
		_ = cleanupTmpIfAlive(nil)
		if isRemoteNoSpaceError(out, errOut) {
			return fmt.Errorf("%w: mv %s -> %s 失败（rc=%d%s）", ErrFlashFloor, tmp, remotePath, code, remoteErrDetail(out, errOut))
		}
		return fmt.Errorf("workflow: mv %s -> %s 失败（rc=%d%s）", tmp, remotePath, code, remoteErrDetail(out, errOut))
	}
	return nil
}

func resolveLiteDropbearXZ(profile ztecfg.DeviceProfile, opts SetupSSHOptions, emit ProgressFunc) ([]byte, string, error) {
	if profile.StaticDropbearARM64 {
		if p := strings.TrimSpace(opts.DropbearPath); p != "" {
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil, "", fmt.Errorf("workflow: 无法读取指定的 ARM64 dropbear XZ 文件 %s: %w", p, err)
			}
			if !isValidXZ(raw) {
				return nil, "", fmt.Errorf("workflow: 指定的 %s 不是有效的 XZ 文件（Lite ARM64 模式需要静态 ARM64 dropbear.xz）", p)
			}
			return raw, "local:" + p, nil
		}
		raw, err := EmbeddedDropbearARM64XZ()
		if err != nil {
			return nil, "", err
		}
		Emit(emit, StepSSH, TotalSteps, "使用内置静态 ARM64 Dropbear 2026.94", "dropbear-arm64.xz", LevelInfo, 40)
		return raw, "embedded:dropbear-arm64-2026.94", nil
	}
	if p := strings.TrimSpace(opts.DropbearPath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, "", fmt.Errorf("workflow: 无法读取指定的 ARMv5 dropbear XZ 文件 %s: %w", p, err)
		}
		if !isValidXZ(raw) {
			return nil, "", fmt.Errorf("workflow: 指定的 %s 不是有效的 XZ 文件（Lite 模式需要静态 ARMv5 dropbear.xz）", p)
		}
		return raw, "local:" + p, nil
	}
	raw, err := EmbeddedDropbearARM5XZ()
	if err != nil {
		return nil, "", err
	}
	Emit(emit, StepSSH, TotalSteps, "使用内置静态 ARMv5 Dropbear 2026.94", "dropbear-arm5.xz", LevelInfo, 40)
	return raw, "embedded:dropbear-arm5-2026.94", nil
}

// downloadFileLite reads remotePath reliably on Lite firmware whose host
// BusyBox v1.17.2 lacks `base64`:
//  1. SSH client or non-Telnet transport with host `base64` delegates to tr.DownloadBytes;
//  2. checks existence/readability first (returning os.ErrNotExist if missing);
//  3. uses ROM BusyBox `base64` via tr.DownloadBytes when available (e.g. SR6110 Telnet);
//  4. falls back to `hexdump -v -e '1/1 "%02x"'` verified with `md5sum` (or ROM BusyBox `md5sum`).
func downloadFileLite(ctx context.Context, tr Transport, remotePath string) ([]byte, error) {
	return downloadFileLiteWithBusyBox(ctx, tr, remotePath, BusyBox)
}

func downloadFileLiteWithBusyBox(ctx context.Context, tr Transport, remotePath, fallbackBusyBox string) ([]byte, error) {
	if _, isSSH := tr.(*sshclient.Client); isSSH {
		return tr.DownloadBytes(ctx, remotePath)
	}
	if _, isTelnet := tr.(*telnet.Client); !isTelnet {
		if out, _, code, err := tr.Run(ctx, "command -v base64 >/dev/null 2>&1 && echo yes || echo no"); err == nil && code == 0 && strings.TrimSpace(out) == "yes" {
			return tr.DownloadBytes(ctx, remotePath)
		}
	}

	q := shellQuote(remotePath)
	chkCmd := fmt.Sprintf("if [ ! -e %s ]; then echo __ZTEPLUS_ENOENT__; elif [ ! -r %s ]; then echo __ZTEPLUS_EACCES__; else echo __ZTEPLUS_OK__; fi", q, q)
	chkOut, _, chkCode, chkErr := tr.Run(ctx, chkCmd)
	if chkErr != nil {
		return nil, chkErr
	}
	if chkCode != 0 {
		return nil, fmt.Errorf("workflow: 检查远端文件 %s 失败（rc=%d）", remotePath, chkCode)
	}
	switch lastNonEmptyLineLite(chkOut) {
	case "__ZTEPLUS_ENOENT__":
		return nil, fmt.Errorf("workflow: 远端文件不存在 %s: %w", remotePath, os.ErrNotExist)
	case "__ZTEPLUS_EACCES__":
		return nil, fmt.Errorf("workflow: 远端文件不可读 %s", remotePath)
	case "__ZTEPLUS_OK__":
	default:
		return nil, fmt.Errorf("workflow: 无法确认远端文件 %s 状态（%q）", remotePath, truncate(strings.TrimSpace(chkOut), 80))
	}

	hasB64, b64Err := hasROMBusyBoxBase64(ctx, tr, fallbackBusyBox, false)
	if b64Err != nil {
		return nil, b64Err
	}
	if hasB64 {
		return tr.DownloadBytes(ctx, remotePath)
	}

	out, _, code, err := tr.Run(ctx, "hexdump -v -e '1/1 \"%02x\"' "+q)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("workflow: hexdump 读取 %s 失败（rc=%d）", remotePath, code)
	}
	var hexBuf strings.Builder
	hexBuf.Grow(len(out))
	for i := 0; i < len(out); i++ {
		switch out[i] {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			hexBuf.WriteByte(out[i])
		}
	}
	decoded, err := hex.DecodeString(hexBuf.String())
	if err != nil {
		return nil, fmt.Errorf("workflow: 解码 %s 十六进制流失败: %w", remotePath, err)
	}
	if err := verifyRemoteMD5WithBusyBox(ctx, tr, remotePath, liteMD5Hex(decoded), fallbackBusyBox); err != nil {
		if !errors.Is(err, errRemoteMD5Unavailable) {
			return nil, err
		}
		szOut, _, szCode, szErr := tr.Run(ctx, "wc -c < "+q)
		if szErr != nil || szCode != 0 {
			return nil, fmt.Errorf("workflow: 校验回读文件 %s 体积失败（rc=%d）", remotePath, szCode)
		}
		szFields := strings.Fields(lastNonEmptyLineLite(szOut))
		if len(szFields) == 0 {
			return nil, fmt.Errorf("workflow: 校验回读文件 %s 体积输出为空", remotePath)
		}
		gotSize, parseErr := strconv.ParseInt(szFields[0], 10, 64)
		if parseErr != nil || gotSize != int64(len(decoded)) {
			return nil, fmt.Errorf("workflow: 回读文件 %s 体积不匹配（got %q, want %d）", remotePath, szFields[0], len(decoded))
		}
	}
	return decoded, nil
}

func readLiteCompanionMeta(ctx context.Context, tr Transport) (*liteCompanionMeta, error) {
	return readLiteCompanionMetaFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func readLiteCompanionMetaFor(ctx context.Context, tr Transport, l liteLayout) (*liteCompanionMeta, error) {
	raw, err := downloadFileLite(ctx, tr, l.MetaPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	var m liteCompanionMeta
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if m.SchemaVersion <= 0 {
		return nil, errors.New("incomplete lite companion metadata")
	}
	return &m, nil
}

func writeLiteCompanionMeta(ctx context.Context, tr Transport, host string, m liteCompanionMeta) error {
	return writeLiteCompanionMetaFor(ctx, tr, host, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}), m)
}

func writeLiteCompanionMetaFor(ctx context.Context, tr Transport, host string, l liteLayout, m liteCompanionMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return uploadFileLite(ctx, tr, host, l.MetaPath, append(data, '\n'), 0o600)
}

func readQDCfgFields(ctx context.Context, tr Transport) map[string]string {
	out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p QDCfg 2>/dev/null")
	if err != nil || code != 0 {
		return nil
	}
	fields := map[string]string{}
	for _, field := range []string{"OwdptsplugindEnable", QDUUEnableField} {
		if val, ok := switchField([]byte(out), QDUUTable, "0", field); ok {
			fields[field] = val
		}
	}
	return fields
}

func setLiteAutostart(ctx context.Context, tr Transport, val string) error {
	if val != "0" && val != "1" {
		return errors.New("无法确认 OwdptsplugindEnable 的目标值")
	}
	cmd := "sendcmd 1 DB set QDCfg 0 OwdptsplugindEnable " + val + " && sendcmd 1 DB save && sync"
	if _, _, code, err := tr.Run(ctx, cmd); err != nil {
		return fmt.Errorf("保存 OwdptsplugindEnable 失败: %w", err)
	} else if code != 0 {
		return fmt.Errorf("保存 OwdptsplugindEnable 失败（rc=%d）", code)
	}
	if readQDCfgFields(ctx, tr)["OwdptsplugindEnable"] != val {
		return errors.New("OwdptsplugindEnable 回读验证失败")
	}
	return nil
}

func readLiteInstallRecord(ctx context.Context, tr Transport) (*installRecord, error) {
	return readLiteInstallRecordFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func readLiteInstallRecordFor(ctx context.Context, tr Transport, l liteLayout) (*installRecord, error) {
	raw, err := downloadFileLite(ctx, tr, l.RecordPath)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil, err
	}
	var rec installRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	if rec.SchemaVersion <= 0 && strings.TrimSpace(rec.Product) == "" {
		return nil, errors.New("incomplete lite install record")
	}
	return &rec, nil
}

func readLiteHostKeyFingerprint(ctx context.Context, tr Transport) (string, error) {
	return readLiteHostKeyFingerprintFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func readLiteHostKeyFingerprintFor(ctx context.Context, tr Transport, l liteLayout) (string, error) {
	cmd := fmt.Sprintf(`[ -s %s ] && %s/bin/dropbearkey -y -f %s 2>/dev/null`,
		shellQuote(l.HostKeyPath), shellQuote(l.RunDir), shellQuote(l.HostKeyPath))
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil || code != 0 {
		return "", fmt.Errorf("dropbearkey -y failed")
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if fp, parseErr := sshParseAuthorizedKey(line); parseErr == nil {
			return fp, nil
		}
	}
	return "", errors.New("no host public key")
}

func sshParseAuthorizedKey(line string) (string, error) {
	parsed := parseAuthorizedKeysData([]byte(strings.TrimSpace(line)+"\n"), "")
	if len(parsed) == 0 {
		return "", errors.New("invalid authorized key")
	}
	return parsed[0].entry.Fingerprint, nil
}

// stopLiteDropbearBody stops only the Lite Dropbear instance. It uses double
// quotes only so it embeds safely inside sh -c '...', avoids bare pgrep -f
// self-matches via the [/] trick, excludes $$ and $PPID, and never calls
// broad `killall dropbear`.
func stopLiteDropbearBody() string {
	return `R=/var/run/dropbear-lite; LK=$R.lock; n=0; while ! mkdir "$LK" 2>/dev/null; do lp=$(cat "$LK/pid" 2>/dev/null); case "$lp" in ""|*[!0-9]*) ;; *) [ -d /proc ]&&[ ! -d "/proc/$lp" ]&&rm -rf "$LK" 2>/dev/null;; esac; n=$((n+1)); [ "$n" -ge 10 ]&&break; sleep 1; done; echo "$$">"$LK/pid" 2>/dev/null; rm -f $R-watch $R-wait $R-ip; k(){ for p in /proc/[0-9]*; do i=${p#/proc/}; [ "$i" = "$$" ]||[ "$i" = "$PPID" ]&&continue; [ -r "$p/cmdline" ]||continue; case "$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null|sed -n 1p)" in [/]tmp/zteplus-lite/bin/dropbear) kill "$1" "$i" 2>/dev/null||:;; esac; done; }; k -TERM; sleep 1; k -KILL; rm -f $R.pid; rm -rf "$LK" 2>/dev/null`
}

func stopLiteDropbearCmd(detached bool) string {
	if !detached {
		return stopLiteDropbearBody()
	}
	return "(setsid /bin/sh -c 'sleep 1; " + stopLiteDropbearBody() + "' </dev/null >/dev/null 2>&1 &)"
}

// Check the live process table, not a removable pidfile. Include the
// supervisor since it may otherwise launch another daemon during repair.
// BusyBox v1.17.2 on ZTE routers omits readlink and grep -x: batch `ls -l`
// across /proc/[0-9]*/exe once (instead of forking per PID on slow ARMv5)
// when readlink is absent, and match daemon, supervisor, and plugin cmdline
// arguments with POSIX case.
const liteStoppedCheck = `test -r /proc/self/cmdline||exit 1;t=$(printf '\t');n=$(printf '\n_');n=${n%_};r=0;l=0;type readlink >/dev/null 2>&1&&r=1||{ type ls >/dev/null 2>&1&&l=1||:;};[ "$r$l" = 01 ]&&{ ls -l /proc/[0-9]*/exe 2>/dev/null|while IFS= read -r e;do case "$e" in *" -> "*) case "${e#* -> }" in /tmp/zteplus-lite/bin/zteplus-lite*|*/rpkg-v1/*) exit 1;;esac;;esac;done||exit 1;};for d in /proc/[0-9]*;do [ -d "$d" ]||continue;[ "$r" = 1 ]&&case "$(readlink "$d/exe" 2>/dev/null)" in /tmp/zteplus-lite/bin/zteplus-lite*|*/rpkg-v1/*) exit 1;;esac;p=${d##*/};[ "$p" != "$$" ]&&[ "$p" != "$PPID" ]&&[ -r "$d/cmdline" ]||continue;a=$(tr "\000" "\n"<"$d/cmdline" 2>/dev/null|sed -n "1,2p");[ -n "$a" ]||continue;case "$a" in *"$n"*) a0=${a%%"$n"*};a1=${a#*"$n"};;*) a0=$a;a1=;;esac;for g in "$a0" "$a1";do case "$g" in /tmp/zteplus-lite/supervise.sh|/tmp/zteplus-lite/bin/zteplus-lite) exit 1;;/*/rpkg-v1/*) case "$g" in *" "*|*"$t"*) ;;*) exit 1;;esac;;esac;done;done;true`

func stopLiteDaemonBody() string {
	return `[ -x /status/zteplus-lite/bin/stop.sh ]&&/bin/sh /status/zteplus-lite/bin/stop.sh 2>/dev/null||:; ` +
		`B=/tmp/zteplus-lite; nl=$(printf "\n_"); nl=${nl%_}; hit=0; ` +
		`k(){ kill "$s" "$1" 2>/dev/null&&hit=1||:; }; ` +
		`ck(){ case "$1" in ""|*[!0-9]*) return 1;; esac; [ "$1" != "$$" ]&&[ "$1" != "$PPID" ]&&[ -r "/proc/$1/cmdline" ]; }; ` +
		`km(){ ck "$1"||return; a=$(tr "\000" "\n"<"/proc/$1/cmdline" 2>/dev/null|sed -n "1,2p"); [ -n "$a" ]||return; ` +
		`case "$a" in *"$nl"*) a0=${a%%"$nl"*}; a1=${a#*"$nl"};; *) a0=$a; a1=;; esac; ` +
		`case "$a0" in $B/supervise.sh|$B/bin/zteplus-lite|*/zteplus-lite|zteplus-lite) k "$1";; /bin/sh|sh|*/sh) case "$a1" in $B/supervise.sh) k "$1";; esac;; esac; }; ` +
		`kp(){ s=$1; ` +
		`for p in $(cat /var/run/zteplus-lite-sup.pid /var/run/zteplus-lite.pid 2>/dev/null) $(pgrep -f "[/]tmp/zteplus-lite/supervise.sh" 2>/dev/null) $(pgrep -f "[/]tmp/zteplus-lite/bin/zteplus-lite" 2>/dev/null); do km "$p"; done; ` +
		`for d in /proc/[0-9]*; do km "${d#/proc/}"; done; }; ` +
		`kp -TERM; killall -TERM zteplus-lite 2>/dev/null&&hit=1||:; if [ "$hit" -eq 1 ]; then sleep 1; kp -KILL; fi; killall -KILL zteplus-lite 2>/dev/null||:; rm -f /var/run/zteplus-lite-sup.pid /var/run/zteplus-lite.pid`
}

const (
	liteStopScriptPath      = "/tmp/zteplus-lite-stop.sh"
	liteStopCheckScriptPath = "/tmp/zteplus-lite-check.sh"
)

// liteStopRunCmd intentionally omits liteStoppedCheck so the outer `sh -c`
// cmdline never contains "/tmp/zteplus-lite/supervise.sh" — preventing even
// legacy pre-fix /status/zteplus-lite/bin/stop.sh (whose pgrep -f matched its
// own grandparent `sh -c`) from sending SIGTERM (rc=143) to the SSH shell.
func liteStopRunCmd() string {
	return "( /bin/sh " + liteStopScriptPath + "; rc=$?; rm -f " + liteStopScriptPath + "; exit $rc )"
}

func liteStopCheckRunCmd() string {
	return "( /bin/sh " + liteStopCheckScriptPath + "; rc=$?; rm -f " + liteStopCheckScriptPath + "; exit $rc )"
}

func stopLiteDaemonCmd() string {
	return stopLiteDaemonBody() + "; " + liteStoppedCheck
}

// runLiteStopDaemon stages both stopLiteDaemonBody() and liteStoppedCheck to
// tmpfs using uploadFileLite (SSH stdin or Telnet-safe printf chunks without
// base64/sha256sum) so every executed command stays well under E2631's ~1 KiB
// telnetd line buffer, and bounds each step with liteTelnetWriteTimeout (25s)
// so single-core ARMv5 devices never trip the 10s default Telnet timeout.
func runLiteStopDaemon(ctx context.Context, tr Transport) (string, string, int, error) {
	return runLiteStopDaemonFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func runLiteStopDaemonFor(ctx context.Context, tr Transport, l liteLayout) (string, string, int, error) {
	script := []byte("#!/bin/sh\n" + l.stopDaemonBody() + "\n")
	if err := uploadFileLite(ctx, tr, "", liteStopScriptPath, script, 0o700); err != nil {
		if ctx.Err() != nil {
			return "", "", 1, ctx.Err()
		}
		if _, isTelnet := tr.(*telnet.Client); isTelnet {
			return "", "", 1, err
		}
		return runWithMinTimeout(ctx, tr, l.stopDaemonCmd(), liteTelnetWriteTimeout)
	}
	out, stderr, code, err := runWithMinTimeout(ctx, tr, liteStopRunCmd(), liteTelnetWriteTimeout)
	if err != nil || code != 0 {
		return out, stderr, code, err
	}
	checkScript := []byte("#!/bin/sh\n" + liteStoppedCheck + "\n")
	if err := uploadFileLite(ctx, tr, "", liteStopCheckScriptPath, checkScript, 0o700); err != nil {
		if ctx.Err() != nil {
			return "", "", 1, ctx.Err()
		}
		if _, isTelnet := tr.(*telnet.Client); isTelnet {
			return "", "", 1, err
		}
		return runWithMinTimeout(ctx, tr, liteStoppedCheck, liteTelnetWriteTimeout)
	}
	return runWithMinTimeout(ctx, tr, liteStopCheckRunCmd(), liteTelnetWriteTimeout)
}

func joinShellOneLine(script string) string {
	lines := nonEmptyLines(script)
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	for i, line := range lines {
		if i > 0 {
			prev := lines[i-1]
			switch {
			case prev == "do", prev == "then", prev == "else", prev == "{",
				strings.HasSuffix(prev, "; do"), strings.HasSuffix(prev, "; then"),
				strings.HasSuffix(prev, " do"), strings.HasSuffix(prev, " then"),
				strings.HasSuffix(prev, "{"), strings.HasSuffix(prev, "&&"),
				strings.HasSuffix(prev, "||"), strings.HasSuffix(prev, "|"):
				b.WriteByte(' ')
			default:
				b.WriteString("; ")
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

const liteFlushScriptPath = "/tmp/zteplus-lite-flush.sh"

func liteFlushRunCmd() string {
	return "( /bin/sh " + liteFlushScriptPath + "; rc=$?; rm -f " + liteFlushScriptPath + "; exit $rc )"
}

func flushLiteFirewallCmd() string {
	return joinShellOneLine(liteFlushFirewallBody)
}

// runLiteFlushFirewall stages liteFlushFirewallBody to tmpfs via uploadFileLite
// so flushing all IPv4/IPv6 chains works reliably over E2631's ~1,024-byte
// Telnet input buffer without truncation.
func runLiteFlushFirewall(ctx context.Context, tr Transport) (string, string, int, error) {
	script := []byte("#!/bin/sh\n" + liteFlushFirewallBody + "\n")
	if err := uploadFileLite(ctx, tr, "", liteFlushScriptPath, script, 0o700); err != nil {
		if ctx.Err() != nil {
			return "", "", 1, ctx.Err()
		}
		if _, isTelnet := tr.(*telnet.Client); isTelnet {
			return "", "", 1, err
		}
		return runWithMinTimeout(ctx, tr, flushLiteFirewallCmd(), liteTelnetWriteTimeout)
	}
	return runWithMinTimeout(ctx, tr, liteFlushRunCmd(), liteTelnetWriteTimeout)
}

const liteResidueScriptPath = "/tmp/zteplus-lite-residue.sh"

func liteResidueRunCmd() string {
	return "( /bin/sh " + liteResidueScriptPath + "; rc=$?; rm -f " + liteResidueScriptPath + "; exit $rc )"
}

var requiredLiteResidueKeys = []string{"nat_dns", "nat_proxy", "filter_guard", "filter_proxy", "filter_paused", "ip6_dns6", "ip6_paused", "bin_dir", "run_bin"}

func liteResidueCheckCommand() string {
	return fmt.Sprintf(
		`rc=0; q(){ c=$(printf '%%s\n' "$1" | grep -Ec -- "$2([[:space:]]|\$)"); echo "$3=$c"; }; `+
			`if n=$(iptables -t nat -S 2>/dev/null); then `+
			`q "$n" ZTEPLUS_DNS_REDIR nat_dns; q "$n" ZTEPLUS_PROXY_REDIR nat_proxy; `+
			`else echo "nat_dns=ERR"; echo "nat_proxy=ERR"; rc=1; fi; `+
			`if f=$(iptables -t filter -S 2>/dev/null); then `+
			`q "$f" ZTEPLUS_LITE_GUARD filter_guard; q "$f" ZTEPLUS_PROXY_GUARD filter_proxy; q "$f" ZTEPLUS_PAUSED filter_paused; `+
			`else echo "filter_guard=ERR"; echo "filter_proxy=ERR"; echo "filter_paused=ERR"; rc=1; fi; `+
			`if v6=$(ip6tables -t filter -S 2>/dev/null); then `+
			`q "$v6" ZTEPLUS_DNS6_GUARD ip6_dns6; q "$v6" ZTEPLUS_PAUSED ip6_paused; `+
			`else echo "ip6_dns6=ERR"; echo "ip6_paused=ERR"; rc=1; fi; `+
			`[ -e %s ] && echo "bin_dir=1" || echo "bin_dir=0"; `+
			`[ -e %s ] && echo "run_bin=1" || echo "run_bin=0"; `+
			`[ "$rc" -eq 0 ]`,
		LiteBinDir, LiteRunDir+"/bin/zteplus-lite")
}

// checkLiteResidue verifies that all seven ZTEPlus-Lite firewall chains (IPv4
// nat/filter and IPv6 filter, including ZTEPLUS_PAUSED) and both
// /status/zteplus-lite/bin and /tmp/zteplus-lite/bin/zteplus-lite are gone.
// It fails closed on non-zero exit status, missing fields, or invalid values.
func checkLiteResidue(ctx context.Context, tr Transport) ([]string, error) {
	return checkLiteResidueFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func checkLiteResidueFor(ctx context.Context, tr Transport, l liteLayout) ([]string, error) {
	var (
		out  string
		code int
		err  error
	)
	checkCmd := l.residueCheckCmd()
	if _, isTelnet := tr.(*telnet.Client); isTelnet {
		script := []byte("#!/bin/sh\n" + checkCmd + "\n")
		if upErr := uploadFileLite(ctx, tr, "", liteResidueScriptPath, script, 0o700); upErr != nil {
			return nil, upErr
		}
		out, _, code, err = runWithMinTimeout(ctx, tr, liteResidueRunCmd(), liteTelnetWriteTimeout)
	} else {
		out, _, code, err = runWithMinTimeout(ctx, tr, checkCmd, liteTelnetWriteTimeout)
	}
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("lite residue check failed (rc=%d): %s", code, truncate(strings.TrimSpace(out), 160))
	}
	counts := map[string]int{}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.Contains(line, "=") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		if val == "" {
			return nil, fmt.Errorf("lite residue check returned empty value for %q", key)
		}
		n, convErr := strconv.Atoi(val)
		if convErr != nil || n < 0 {
			return nil, fmt.Errorf("lite residue check returned invalid value %q for %q", val, key)
		}
		counts[key] = n
	}
	var residue []string
	for _, key := range requiredLiteResidueKeys {
		n, ok := counts[key]
		if !ok {
			return nil, fmt.Errorf("lite residue check missing required field %q", key)
		}
		if n > 0 {
			residue = append(residue, key)
		}
	}
	return residue, nil
}

type liteSSHPreflightFunc func(ctx context.Context, tr Transport, sshPeak, sshSteady int64) error

// setupSSHLite deploys persistent static ARMv5 Dropbear SSH onto /status/zteplus-lite/ssh
// wired through the tiny /owdptsplugin/bin/owdpts hook (< 1 KiB, version 99.0.0)
// and QDCfg.OwdptsplugindEnable=1, enforcing >= 2.5 MiB free on /status.
func setupSSHLite(
	ctx context.Context,
	req Request,
	deps Deps,
	opts SetupSSHOptions,
	profile ztecfg.DeviceProfile,
	preBackup *BackupResult,
	preflight sshPreflightFunc,
	emit ProgressFunc,
) (*SSHResult, error) {
	var wrapped liteSSHPreflightFunc
	if preflight != nil {
		wrapped = func(ctx context.Context, tr Transport, sshPeak, _ int64) error {
			return preflight(ctx, tr, sshPeak)
		}
	}
	return setupSSHLiteCore(ctx, req, deps, opts, profile, preBackup, wrapped, emit)
}

func setupSSHLiteCore(
	ctx context.Context,
	req Request,
	deps Deps,
	opts SetupSSHOptions,
	profile ztecfg.DeviceProfile,
	preBackup *BackupResult,
	preflight liteSSHPreflightFunc,
	emit ProgressFunc,
) (_ *SSHResult, retErr error) {
	layout := liteLayoutFor(profile)
	host := req.HostOrDefault()
	res := &SSHResult{PluginInfoRow: -1}

	backup := preBackup
	if backup == nil || !backup.Verified || backup.ConfigPath == "" || VerifyManifest(backup.Dir) != nil {
		var err error
		backup, err = BackupStock(ctx, req, deps, emit)
		if err != nil {
			return nil, fmt.Errorf("%w: 冷备失败，已中止（未写入任何内容）: %w", ErrBackupRequired, err)
		}
	}
	res.BackupDir = backup.Dir
	if backup != nil && backup.Firmware != "" {
		minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
		if !ztecfg.FirmwareSupported(backup.Firmware, minimum) {
			return nil, fmt.Errorf("workflow: 当前固件 %s 低于 %s 支持的最低版本 %s，请先在原厂后台升级原厂固件后再固化 SSH",
				backup.Firmware, firstNonEmpty(profile.DisplayName, profile.ID), minimum)
		}
	}

	write, telnetBootstrapped, activeTelnetPW, err := openWriteTransportWithTelnetPassword(ctx, req, deps, backup, emit)
	if err != nil {
		return nil, err
	}
	if activeTelnetPW != "" && req.TelnetPassword == "" {
		req.TelnetPassword = activeTelnetPW
	}
	defer func() {
		if write != nil {
			_ = write.Close()
		}
	}()
	// After SSH verification Telnet may be closed. Transfer lock cleanup
	// to the verified SSH transport before closing either connection.
	lockTransport := write
	lockOwner, err := takeMaintenance(ctx, write)
	if err != nil {
		return nil, err
	}
	release := sync.OnceValue(func() error {
		return releaseMaintenance(lockTransport, lockOwner, func(c context.Context) (Transport, func(), error) {
			return acquireRecoveryTransport(c, nil, telnetBootstrapped, req, deps, backup)
		})
	})
	defer func() {
		if err := release(); err != nil {
			retErr = errors.Join(retErr, err)
		}
	}()

	// Fail closed when probing pre-existing SSH/hook state so a transient
	// cold-boot timeout can never trick the installer into skipping backup and
	// wiping existing SSH keys on failure.
	preDir, dirErr := remoteDirExists(ctx, write, layout.SSHDir)
	if dirErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(dirErr) {
		if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
			write = fresh
			lockTransport = fresh
			preDir, dirErr = remoteDirExists(ctx, write, layout.SSHDir)
		} else {
			write = nil
			lockTransport = nil
		}
	}
	if dirErr != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 是否已存在，已中止以保护原有密钥: %w", layout.SSHDir, dirErr)
	}
	res.PreExistingDir = preDir

	var (
		hookExists            bool
		hookDirExists         bool
		pluginDaemonHookState string
	)
	if layout.PluginDaemonMode {
		var hookErr error
		pluginDaemonHookState, hookErr = inspectPluginDaemonHook(ctx, write, layout)
		if hookErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(hookErr) {
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				lockTransport = fresh
				pluginDaemonHookState, hookErr = inspectPluginDaemonHook(ctx, write, layout)
			} else {
				write = nil
				lockTransport = nil
			}
		}
		if hookErr != nil {
			return nil, fmt.Errorf("workflow: 无法确认 %s 挂钩状态，已中止以保护原有服务: %w", layout.HookPath, hookErr)
		}
		hookExists = pluginDaemonHookState == "owned"
		res.PreExistingRow = hookExists
	} else {
		var hookErr error
		hookExists, hookErr = remoteFileExists(ctx, write, LiteHookDir+"/start.sh")
		if hookErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(hookErr) {
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				lockTransport = fresh
				hookExists, hookErr = remoteFileExists(ctx, write, LiteHookDir+"/start.sh")
			} else {
				write = nil
				lockTransport = nil
			}
		}
		if hookErr != nil {
			return nil, fmt.Errorf("workflow: 无法确认 %s/start.sh 是否已存在，已中止: %w", LiteHookDir, hookErr)
		}
		res.PreExistingRow = hookExists

		var hookDirErr error
		hookDirExists, hookDirErr = remoteDirExists(ctx, write, LiteHookDir)
		if hookDirErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(hookDirErr) {
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				lockTransport = fresh
				hookDirExists, hookDirErr = remoteDirExists(ctx, write, LiteHookDir)
			} else {
				write = nil
				lockTransport = nil
			}
		}
		if hookDirErr != nil {
			return nil, fmt.Errorf("workflow: 无法确认 %s 目录是否已存在，已中止以保护原有插件: %w", LiteHookDir, hookDirErr)
		}
		if hookExists {
			hookDirExists = true
		}
	}
	existingMeta, _ := readLiteCompanionMetaFor(ctx, write, layout)

	fastPathReady := false
	if res.PreExistingDir && hookExists &&
		opts.DropbearPath == "" && opts.DropbearURL == "" &&
		!opts.ReplaceAllKeys && !opts.ForceReinstall {
		probeCmd := fmt.Sprintf("test -s %s && test -x %s && grep 'sync_dev_nodes' %s >/dev/null 2>&1 && grep -- '--watch-lan' %s >/dev/null 2>&1 && test -x %s && echo ready || echo missing",
			shellQuote(layout.DropbearXZ), shellQuote(layout.SSHStartPath), shellQuote(layout.SSHStartPath), shellQuote(layout.SSHStartPath), shellQuote(layout.hookProbeTarget()))
		if probeOut, _, probeCode, probeErr := write.Run(ctx, probeCmd); probeErr == nil && probeCode == 0 && strings.TrimSpace(probeOut) == "ready" {
			fastPathReady = true
		}
	}

	var (
		dropbearXZ []byte
		source     string
		sshPeak    int64
		sshSteady  int64
		free       int64
		dfErr      error
	)
	if fastPathReady {
		const fastAuthPeak = int64(4096)
		if preflight != nil {
			if err := preflight(ctx, write, fastAuthPeak, fastAuthPeak); err != nil {
				return nil, err
			}
		}
		free, dfErr = dfBytes(ctx, write, layout.RootDir)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", layout.RootDir, dfErr)
		}
		if free-fastAuthPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 追加 SSH 公钥预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(fastAuthPeak), layout.RootDir, humanBytes(free), humanBytes(free-fastAuthPeak), humanBytes(FlashFloorBytes))
		}
	} else {
		dropbearXZ, source, err = resolveLiteDropbearXZ(profile, opts, emit)
		if err != nil {
			return nil, err
		}
		res.DropbearSource = source
		sshPeak = liteSSHFlashPeak(int64(len(dropbearXZ)), 1024)
		sshSteady = liteSSHSteadyState(int64(len(dropbearXZ)), 1024)
		if preflight != nil {
			if err := preflight(ctx, write, sshPeak, sshSteady); err != nil {
				return nil, err
			}
		}
		free, dfErr = dfBytes(ctx, write, layout.RootDir)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", layout.RootDir, dfErr)
		}
		if free-sshPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(sshPeak), layout.RootDir, humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
		}
	}

	keyPath := req.SSHKeyPath
	if keyPath == "" {
		keyPath = filepath.Join(req.WorkDirOrDefault(), "keys", "zteplus_ed25519")
	}
	var (
		kp             *sshclient.KeyPair
		reused         bool
		pendingKeyPath string
		keyCommitted   bool
	)
	if opts.ForceKey {
		if _, statErr := os.Stat(keyPath); statErr == nil {
			kp, err = sshclient.GenerateEd25519Keypair("zteplus-companion")
			if err != nil {
				return nil, err
			}
			pendingKeyPath, err = uniqueSiblingPath(keyPath, ".pending-"+timestamp())
			if err != nil {
				return nil, err
			}
			if err := sshclient.WriteKeyFile(pendingKeyPath, kp.PrivateKeyPEM); err != nil {
				return nil, err
			}
			defer func() {
				if !keyCommitted && pendingKeyPath != "" {
					_ = os.Remove(pendingKeyPath)
				}
			}()
		}
	}
	if kp == nil {
		kp, reused, err = loadOrCreateKey(keyPath, opts.ForceKey)
		if err != nil {
			return nil, err
		}
		keyCommitted = true
	}
	res.KeyPath = keyPath
	res.KeyReused = reused
	res.PublicKey = kp.PublicKeyLine
	res.Fingerprint = kp.Fingerprint

	authorizedLine, err := sshclient.AuthorizedKeysLine(kp.PublicKeyLine)
	if err != nil {
		return nil, err
	}

	probeReq := req
	if pendingKeyPath != "" {
		probeReq.SSHKeyPath = pendingKeyPath
	} else {
		probeReq.SSHKeyPath = keyPath
	}
	if !res.PreExistingDir {
		probeReq.SSHHostKey = ""
	}
	probeReq.WebPassword = ""
	probeReq.TelnetPassword = ""

	var (
		verify   Transport
		probeErr error
	)

	if fastPathReady {
		verify, probeErr = tryLiteSSHFastPathFor(ctx, write, deps, probeReq, host, layout, authorizedLine)
		if probeErr == nil && verify != nil {
			res.FastPathUsed = true
			res.DropbearSource = "existing:router"
			Emit(emit, StepUpload, TotalSteps, "已快速追加本机 SSH 公钥（Lite Beta）", layout.AuthorizedKeys, LevelInfo, 60)
		} else {
			var readAbort *authKeysReadError
			if errors.As(probeErr, &readAbort) || errors.Is(probeErr, sshclient.ErrHostKeyChanged) || ctx.Err() != nil {
				return nil, probeErr
			}
			if telnetBootstrapped && isRetryableTelnetError(probeErr) {
				Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥时 Telnet 连接异常，正在重连", safeErr(probeErr), LevelWarn, 41)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					write = fresh
					lockTransport = fresh
				} else {
					write = nil
					lockTransport = nil
					return nil, fmt.Errorf("workflow: 快速追加 SSH 公钥超时且 Telnet 重连失败: %w", probeErr)
				}
			}
			Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥未通过，回退到完整重新部署", safeErr(probeErr), LevelWarn, 42)
			fastPathReady = false
			verify = nil
			probeErr = nil
			dropbearXZ, source, err = resolveLiteDropbearXZ(profile, opts, emit)
			if err != nil {
				return nil, err
			}
			res.DropbearSource = source
			sshPeak = liteSSHFlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1))
			sshSteady = liteSSHSteadyState(int64(len(dropbearXZ)), int64(len(authorizedLine)+1))
			if preflight != nil {
				if err := preflight(ctx, write, sshPeak, sshSteady); err != nil {
					return nil, err
				}
			}
			free, dfErr = dfBytes(ctx, write, layout.RootDir)
			if dfErr != nil {
				return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", layout.RootDir, dfErr)
			}
			if free-sshPeak < FlashFloorBytes {
				return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
					ErrFlashFloor, humanBytes(sshPeak), layout.RootDir, humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
			}
		}
	}

	if !fastPathReady {
		if exactPeak := liteSSHFlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1)); exactPeak > sshPeak && free-exactPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(exactPeak), layout.RootDir, humanBytes(free), humanBytes(free-exactPeak), humanBytes(FlashFloorBytes))
		}
		hookSnap := &liteHookSnapshot{dirExisted: hookDirExists}
		restoreHookSnapshotBestEffort := func(triggerErr error) error {
			if layout.PluginDaemonMode || !hookSnap.taken || strings.Contains(triggerErr.Error(), "回滚原厂挂钩目录") {
				return nil
			}
			if telnetBootstrapped && write != nil && (isRetryableTelnetError(triggerErr) || ctx.Err() != nil) {
				_ = write.Close()
				write = nil
				lockTransport = nil
			}
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			rbTr, rbClose, rbConnErr := acquireRecoveryTransport(rbCtx, write, telnetBootstrapped, req, deps, backup)
			if rbConnErr != nil {
				return fmt.Errorf("无法连接路由器核对/回滚原厂挂钩目录（原厂玩辰插件可能需要重新恢复）: %w", rbConnErr)
			}
			if rbClose != nil {
				lockTransport = rbTr
				defer func() {
					_ = release()
					lockTransport = nil
					rbClose()
				}()
			}
			return hookSnap.restoreIfTaken(rbCtx, rbTr)
		}
		if layout.PluginDaemonMode {
			var pdErr error
			pluginDaemonHookState, pdErr = preflightPluginDaemonHook(ctx, write, layout)
			if pdErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(pdErr) {
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					write = fresh
					lockTransport = fresh
					pluginDaemonHookState, pdErr = preflightPluginDaemonHook(ctx, write, layout)
				} else {
					write = nil
					lockTransport = nil
				}
			}
			if pdErr != nil {
				return nil, pdErr
			}
		} else {
			if clearErr := clearLiteHookBackupStrict(ctx, write); clearErr != nil {
				if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(clearErr) {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						write = fresh
						lockTransport = fresh
						clearErr = clearLiteHookBackupStrict(ctx, write)
					} else {
						write = nil
						lockTransport = nil
					}
				}
				if clearErr != nil {
					return nil, clearErr
				}
			}
			if hookPreflightErr := preflightLiteHookPartitionWithSnapshot(ctx, write, emit, hookSnap); hookPreflightErr != nil {
				if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(hookPreflightErr) {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						write = fresh
						lockTransport = fresh
						hookPreflightErr = preflightLiteHookPartitionWithSnapshot(ctx, write, emit, hookSnap)
					} else {
						write = nil
						lockTransport = nil
					}
				}
				if hookPreflightErr != nil {
					if rbErr := restoreHookSnapshotBestEffort(hookPreflightErr); rbErr != nil {
						hookPreflightErr = errors.Join(hookPreflightErr, rbErr)
					} else if telnetBootstrapped && write != nil && (isRetryableTelnetError(hookPreflightErr) || ctx.Err() != nil) {
						_ = write.Close()
						write = nil
						lockTransport = nil
					}
					return nil, hookPreflightErr
				}
			}
		}
		if res.PreExistingDir {
			if _, _, code, err := write.Run(ctx, "rm -rf /tmp/zteplus-lite-ssh.prev && cp -a "+layout.SSHDir+" /tmp/zteplus-lite-ssh.prev"); err != nil || code != 0 {
				origErr := fmt.Errorf("workflow: 无法备份已存在的 %s，拒绝覆盖", layout.SSHDir)
				triggerErr := origErr
				if err != nil {
					triggerErr = err
				}
				if rbErr := restoreHookSnapshotBestEffort(triggerErr); rbErr != nil {
					return nil, errors.Join(origErr, rbErr)
				}
				return nil, origErr
			}
			if _, _, code, err := runWithMinTimeout(ctx, write, layout.backupMasterScriptsCmd(), liteTelnetWriteTimeout); err != nil || code != 0 {
				_, _, _, _ = write.Run(ctx, "rm -rf /tmp/zteplus-lite-ssh.prev "+liteMasterPrevBackupDir)
				origErr := fmt.Errorf("workflow: 无法备份已存在的 %s 启动脚本，拒绝覆盖", layout.BaseDir)
				triggerErr := origErr
				if err != nil {
					triggerErr = err
				}
				if rbErr := restoreHookSnapshotBestEffort(triggerErr); rbErr != nil {
					return nil, errors.Join(origErr, rbErr)
				}
				return nil, origErr
			}
		}

		cleanupFailedDeploy := func() error {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			rbTr, rbClose, rbConnErr := acquireRecoveryTransport(rbCtx, write, telnetBootstrapped, req, deps, backup)
			if rbConnErr != nil {
				if hookSnap.taken {
					return fmt.Errorf("无法连接路由器完成回滚（可能残留未完成的部署文件，原厂玩辰插件可能需要重新恢复）: %w", rbConnErr)
				}
				return fmt.Errorf("无法连接路由器完成回滚（可能残留未完成的部署文件）: %w", rbConnErr)
			}
			if rbClose != nil {
				lockTransport = rbTr
				defer func() {
					release()
					lockTransport = nil
					rbClose()
				}()
			}
			rollbackHookDir := func() error {
				if layout.PluginDaemonMode {
					if pluginDaemonHookState == "stock" || pluginDaemonHookState == "absent" {
						return restoreStockPluginDaemonSymlink(rbCtx, rbTr, layout)
					}
					return nil
				}
				if hookSnap.taken {
					return hookSnap.restoreIfTaken(rbCtx, rbTr)
				}
				if !hookDirExists {
					out, errOut, code, err := runWithMinTimeout(rbCtx, rbTr, "rm -rf "+LiteHookDir+" && sync", liteTelnetWriteTimeout)
					if err != nil {
						return fmt.Errorf("清理新建挂钩目录 %s 失败: %w", LiteHookDir, err)
					}
					if code != 0 {
						return fmt.Errorf("清理新建挂钩目录 %s 失败（rc=%d%s）", LiteHookDir, code, remoteErrDetail(out, errOut))
					}
				}
				return nil
			}
			var rbErrs error
			if res.PreExistingDir {
				if _, _, rbCode, rbErr := rbTr.Run(rbCtx, "if [ -d /tmp/zteplus-lite-ssh.prev ]; then rm -rf "+layout.SSHDir+" && mv /tmp/zteplus-lite-ssh.prev "+layout.SSHDir+"; else exit 2; fi"); rbErr != nil || rbCode != 0 {
					rbErrs = errors.Join(rbErrs, fmt.Errorf("回滚原 %s 失败（rc=%d, err=%v）", layout.SSHDir, rbCode, rbErr))
				}
				if _, _, mCode, mErr := runWithMinTimeout(rbCtx, rbTr, layout.restoreMasterScriptsCmd(), liteTelnetWriteTimeout); mErr != nil || mCode != 0 {
					rbErrs = errors.Join(rbErrs, fmt.Errorf("回滚原 %s 启动脚本失败（rc=%d, err=%v）", layout.BaseDir, mCode, mErr))
				}
				if hookRbErr := rollbackHookDir(); hookRbErr != nil {
					rbErrs = errors.Join(rbErrs, hookRbErr)
				}
				_, _, _, _ = rbTr.Run(rbCtx, "rm -f "+shellQuote(layout.RunDir+"/bin/dropbear")+" "+shellQuote(layout.RunDir+"/bin/.dropbear.md5"))
				_, _, _, _ = rbTr.Run(rbCtx, "/bin/sh "+layout.SSHStartPath+" 2>/dev/null || true")
				return rbErrs
			}
			rmCmd := stopLiteDropbearBody() + "; rm -rf " + layout.SSHDir + " " +
				shellQuote(layout.RunDir+"/bin/dropbear") + " " +
				shellQuote(layout.RunDir+"/bin/.dropbear.md5") + " " +
				shellQuote(layout.RunDir+"/bin/dropbearkey") + " " +
				shellQuote(liteDropbearPIDFile) +
				"; if [ ! -e " + shellQuote(layout.BinaryXZ) + " ]; then rm -f " + shellQuote(layout.MasterStartPath) + " " + shellQuote(layout.MasterStopPath) + "; fi" +
				"; rmdir " + layout.BinDir + " " + layout.BaseDir + " 2>/dev/null || true; sync"
			if _, _, rmCode, rmErr := rbTr.Run(rbCtx, rmCmd); rmErr != nil || rmCode != 0 {
				rbErrs = errors.Join(rbErrs, fmt.Errorf("清理未完成的 Lite SSH 残留失败（rc=%d, err=%v）", rmCode, rmErr))
			}
			if hookRbErr := rollbackHookDir(); hookRbErr != nil {
				rbErrs = errors.Join(rbErrs, hookRbErr)
			}
			return rbErrs
		}
		failLiteDeploy := func(origErr error) (*SSHResult, error) {
			if telnetBootstrapped && write != nil && (isRetryableTelnetError(origErr) || ctx.Err() != nil) {
				_ = write.Close()
				write = nil
				lockTransport = nil
			}
			if rbErr := cleanupFailedDeploy(); rbErr != nil {
				return nil, errors.Join(origErr, rbErr)
			}
			return nil, origErr
		}

		archLabel := "ARMv5"
		if profile.StaticDropbearARM64 {
			archLabel = "ARM64"
		}
		Emit(emit, StepUpload, TotalSteps, fmt.Sprintf("正在部署静态 %s Dropbear SSH（Lite Beta）", archLabel), layout.SSHDir, LevelInfo, 45)
		uploadCtx := withLiteHTTPPullState(ctx)
		dropbearXZDone := false
		if err := uploadLiteSSHTreeTrackedFor(uploadCtx, write, host, layout, dropbearXZ, authorizedLine, opts.ReplaceAllKeys, &dropbearXZDone, hookSnap); err != nil {
			if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(err) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 写入超时或连接中断，等待闪存稳定后自动重连重试", safeErr(err), LevelWarn, 48)
				if sleepErr := deps.sleep(ctx, 2*time.Second); sleepErr == nil {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						write = fresh
						lockTransport = fresh
						cleanTmpCmd := fmt.Sprintf(
							"rm -f %s/*.tmp %s/*.b64 %s/*.tmp %s/*.b64 %s/*.tmp %s/*.b64 %s/bin/*.tmp %s/bin/.version.tmp %s/bin/.version.b64",
							layout.SSHDir, layout.SSHDir, layout.BaseDir, layout.BaseDir, LiteHookDir, LiteHookDir, LiteHookDir, LiteHookDir, LiteHookDir)
						if layout.PluginDaemonMode {
							cleanTmpCmd = fmt.Sprintf(
								"rm -f %s/*.tmp %s/*.b64 %s/*.tmp %s/*.b64 %s.tmp %s.b64",
								layout.SSHDir, layout.SSHDir, layout.BaseDir, layout.BaseDir, layout.HookPath, layout.HookPath)
						}
						if _, _, rc, cleanErr := write.Run(ctx, cleanTmpCmd); cleanErr != nil {
							return failLiteDeploy(fmt.Errorf("重试前清理临时文件失败: %w", cleanErr))
						} else if rc != 0 {
							return failLiteDeploy(fmt.Errorf("重试前清理临时文件失败（rc=%d）", rc))
						}
						if dropbearXZDone {
							okExists, exErr := remoteFileExists(ctx, write, layout.DropbearXZ)
							if exErr != nil {
								_ = write.Close()
								write = nil
								lockTransport = nil
								return failLiteDeploy(fmt.Errorf("重试前核验已上传文件失败: %w", exErr))
							}
							if !okExists {
								dropbearXZDone = false
							}
						}
						remXZ := int64(len(dropbearXZ))
						if dropbearXZDone {
							remXZ = 0
						}
						retryPeak := liteSSHFlashPeak(remXZ, int64(len(authorizedLine)+1))
						retryFree, retryDFErr := dfBytes(ctx, write, layout.RootDir)
						if retryDFErr != nil {
							err = fmt.Errorf("workflow: 重试前无法读取 %s 剩余空间: %w", layout.RootDir, retryDFErr)
						} else if retryFree-retryPeak < FlashFloorBytes {
							err = fmt.Errorf("%w: 重试部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
								ErrFlashFloor, humanBytes(retryPeak), layout.RootDir, humanBytes(retryFree), humanBytes(retryFree-retryPeak), humanBytes(FlashFloorBytes))
						} else {
							err = uploadLiteSSHTreeTrackedFor(uploadCtx, write, host, layout, dropbearXZ, authorizedLine, opts.ReplaceAllKeys, &dropbearXZDone, hookSnap)
						}
					} else {
						write = nil
						lockTransport = nil
					}
				}
			}
			if err != nil {
				return failLiteDeploy(err)
			}
		}
		if telnetBootstrapped {
			stopErr := stopBeforeStart(ctx, write, stopLiteDropbearBody())
			if stopErr != nil && ctx.Err() == nil && isRetryableTelnetError(stopErr) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 连接中断，正在自动重连", safeErr(stopErr), LevelWarn, 56)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					write = fresh
					lockTransport = fresh
					stopErr = stopBeforeStart(ctx, write, stopLiteDropbearBody())
				} else {
					write = nil
					lockTransport = nil
					return failLiteDeploy(fmt.Errorf("workflow: 停止旧 Lite Dropbear 时 Telnet 断开且重连失败: %w", stopErr))
				}
			}
			if stopErr != nil {
				return failLiteDeploy(stopErr)
			}
		}
		_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(layout.RunDir+"/bin/dropbear")+" "+shellQuote(layout.RunDir+"/bin/.dropbear.md5"))
		_, _, code, startErr := runWithMinTimeout(ctx, write, "/bin/sh "+layout.SSHStartPath, liteTelnetWriteTimeout)
		if startErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(startErr) {
			Emit(emit, StepSSH, TotalSteps, "启动 Lite SSH 时 Telnet 连接中断，正在自动重连重试", safeErr(startErr), LevelWarn, 57)
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				lockTransport = fresh
				_, _, code, startErr = runWithMinTimeout(ctx, write, "/bin/sh "+layout.SSHStartPath, liteTelnetWriteTimeout)
			} else {
				write = nil
				lockTransport = nil
			}
		}
		if startErr != nil {
			return failLiteDeploy(startErr)
		} else if code != 0 {
			return failLiteDeploy(fmt.Errorf("workflow: Lite dropbear 启动脚本失败（rc=%d）", code))
		}

		for attempt := 0; attempt < 12; attempt++ {
			verify, probeErr = deps.openSSH(ctx, probeReq)
			if probeErr == nil && verify != nil {
				break
			}
			if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
				break
			}
			if attempt < 11 {
				if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
					probeErr = sleepErr
					break
				}
			}
		}
		if probeErr != nil || verify == nil {
			diagSuffix := diagnoseSSHWithTarget(ctx, write, probeReq.Host, probeErr, runtime.GOOS, emit, liteVerifyDiagCmd)
			if rbErr := cleanupFailedDeploy(); rbErr != nil {
				return nil, fmt.Errorf("%w: 新的 Lite SSH 密钥无法登录且恢复原状失败（%w）: %v%s", ErrSSHNotVerified, rbErr, probeErr, diagSuffix)
			}
			return nil, fmt.Errorf("%w: 新的 Lite SSH 密钥无法登录，已保留原状: %v%s", ErrSSHNotVerified, probeErr, diagSuffix)
		}
		if res.PreExistingDir {
			_, _, _, _ = write.Run(ctx, "rm -rf /tmp/zteplus-lite-ssh.prev "+liteMasterPrevBackupDir)
		}
	}
	lockTransport = verify
	defer func() { release(); _ = verify.Close() }()

	if pendingKeyPath != "" {
		if err := commitRotatedKey(keyPath, pendingKeyPath); err != nil {
			return nil, fmt.Errorf("workflow: 新密钥已验证但本地归档旧密钥失败（旧密钥未删除）: %w", err)
		}
		keyCommitted = true
	}

	res.Verified = true
	if u, ok := verify.(interface{ User() string }); ok {
		res.User = u.User()
	}
	if hk, ok := verify.(interface{ HostKeyFingerprint() string }); ok {
		res.HostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
	}
	if res.HostKeyFingerprint == "" {
		if fp, fpErr := readLiteHostKeyFingerprintFor(ctx, verify, layout); fpErr == nil && fp != "" {
			res.HostKeyFingerprint = fp
		}
	}
	Emit(emit, StepVerify, TotalSteps, "SSH 登录验证通过（Lite Beta）", firstNonEmpty(res.User, "root"), LevelInfo, 70)

	if existingMeta == nil {
		existingMeta = &liteCompanionMeta{SchemaVersion: 1, CreatedAt: timestamp(), PreExistingSSH: res.PreExistingDir}
	}
	if layout.PluginDaemonMode {
		state, hkErr := inspectPluginDaemonHook(ctx, verify, layout)
		if hkErr != nil || state != "owned" {
			return nil, fmt.Errorf("pluginDaemon 自启挂钩回读未确认（state=%q, err=%v），未关闭 Telnet", state, hkErr)
		}
		if err := writeLiteCompanionMetaFor(ctx, verify, host, layout, *existingMeta); err != nil {
			return nil, fmt.Errorf("保存 Lite 归属记录失败，未关闭 Telnet: %w", err)
		}
		Emit(emit, StepPlugin, TotalSteps, "已验证 pluginDaemon 自启挂钩", layout.HookPath, LevelInfo, 78)
	} else {
		// Enable QDCfg.OwdptsplugindEnable ONLY after SSH login is verified.
		qdFields := readQDCfgFields(ctx, verify)
		origOwdpts := strings.TrimSpace(qdFields["OwdptsplugindEnable"])
		origUU := strings.TrimSpace(qdFields["QdUUplugindEnable"])
		if origOwdpts != "0" && origOwdpts != "1" {
			return nil, errors.New("无法读取 OwdptsplugindEnable 原值，未关闭 Telnet")
		}
		// Keep the original value across retries even if save or readback fails.
		if existingMeta.OriginalOwdptsEnable == "" || existingMeta.OriginalUUEnable == "" {
			existingMeta.OriginalOwdptsEnable = firstNonEmpty(existingMeta.OriginalOwdptsEnable, origOwdpts)
			existingMeta.OriginalUUEnable = firstNonEmpty(existingMeta.OriginalUUEnable, origUU)
			if err := writeLiteCompanionMetaFor(ctx, verify, host, layout, *existingMeta); err != nil {
				return nil, fmt.Errorf("保存 Lite 自启原值失败，未关闭 Telnet: %w", err)
			}
		}
		if err := setLiteAutostart(ctx, verify, "1"); err != nil {
			return nil, fmt.Errorf("Lite 自启未确认，未关闭 Telnet: %w", err)
		}
		clearLiteHookBackup(ctx, verify)
		Emit(emit, StepPlugin, TotalSteps, "已验证 owdpts 自启挂钩", LiteHookDir, LevelInfo, 78)
	}

	// Lock the available silent-upgrade switches over verified SSH.
	liveFW := liveFirmware(ctx, verify)
	localOrigSwitches := readLocalUpgradeSwitchesFallbackForIdentity(req.WorkDirOrDefault(), host, res.HostKeyFingerprint, profile.ID, liveFW)
	if opts.LockUpgrade {
		locked, origSw, lockErr := lockUpgradeSwitches(ctx, verify)
		if len(origSw) > 0 {
			res.OriginalSwitches = origSw
		}
		if lockErr != nil {
			Emit(emit, StepSSH, TotalSteps, "锁定静默升级开关失败", safeErr(lockErr), LevelWarn, 82)
		} else {
			res.UpgradeSwitches = locked
			Emit(emit, StepSSH, TotalSteps, "已锁定静默升级开关", fmt.Sprintf("%d 项", len(locked)), LevelInfo, 85)
		}
	}

	merged := mergeSwitchOriginals(existingMeta.OriginalSwitches, localOrigSwitches, res.OriginalSwitches)
	if len(merged) > len(existingMeta.OriginalSwitches) {
		existingMeta.OriginalSwitches = merged
		if err := writeLiteCompanionMetaFor(ctx, verify, host, layout, *existingMeta); err != nil {
			return nil, fmt.Errorf("保存 Lite 升级开关原值失败，未关闭 Telnet: %w", err)
		}
	}
	res.OriginalSwitches = cloneStringMap(existingMeta.OriginalSwitches)

	// Close plaintext Telnet ONLY after SSH is verified.
	if opts.KeepTelnet {
		res.TelnetKept = true
		Emit(emit, StepSSH, TotalSteps, "按要求保留明文 Telnet", "仅建议调试时使用", LevelWarn, 90)
	} else {
		if _, err := setTelnetOverSSHProfile(ctx, verify, false, profile, emit); err != nil {
			Emit(emit, StepSSH, TotalSteps, "关闭 Telnet 失败", "SSH 仍然可用", LevelWarn, 92)
		} else {
			res.TelnetClosed = true
			Emit(emit, StepSSH, TotalSteps, "已关闭明文 Telnet", "SSH 已可独立使用", LevelInfo, 95)
		}
	}

	Emit(emit, StepDone, TotalSteps, "Lite SSH 固化完成（Beta）",
		fmt.Sprintf("密钥 %s", filepath.Base(keyPath)), LevelDone, 100)
	return res, nil
}

func tryLiteSSHFastPath(ctx context.Context, write Transport, deps Deps, probeReq Request, host, authorizedLine string) (Transport, error) {
	return tryLiteSSHFastPathFor(ctx, write, deps, probeReq, host, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}), authorizedLine)
}

func tryLiteSSHFastPathFor(ctx context.Context, write Transport, deps Deps, probeReq Request, host string, l liteLayout, authorizedLine string) (Transport, error) {
	existing, existed, err := readRemoteAuthorizedKeysFailClosed(ctx, write, l.AuthorizedKeys)
	if err != nil {
		return nil, err
	}
	merged := mergeAuthorizedKeys(existing, authorizedLine)
	if err := uploadFileLite(ctx, write, host, l.AuthorizedKeys, merged, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 写入 %s 失败: %w", l.AuthorizedKeys, err)
	}
	failWithRollback := func(origErr error) (Transport, error) {
		if rbErr := restoreAuthorizedKeysWithDetachedCtx(ctx, write, host, l.AuthorizedKeys, existing, existed, true); rbErr != nil {
			return nil, errors.Join(origErr, rbErr)
		}
		return nil, origErr
	}
	chmodCmd := fmt.Sprintf("chmod 0700 %s && chmod 0600 %s", l.SSHDir, l.AuthorizedKeys)
	if _, _, code, chmodErr := write.Run(ctx, chmodCmd); chmodErr != nil || code != 0 {
		if chmodErr != nil {
			return failWithRollback(chmodErr)
		}
		return failWithRollback(fmt.Errorf("workflow: 设置 Lite SSH 权限失败"))
	}
	verify, probeErr := deps.openSSH(ctx, probeReq)
	if probeErr == nil && verify != nil {
		return verify, nil
	}
	if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
		return failWithRollback(fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr))
	}
	if ctx.Err() != nil {
		return failWithRollback(ctx.Err())
	}
	if _, _, code, startErr := write.Run(ctx, "/bin/sh "+l.SSHStartPath); startErr != nil || code != 0 {
		if startErr != nil {
			return failWithRollback(startErr)
		}
		return failWithRollback(fmt.Errorf("workflow: Lite dropbear 启动失败"))
	}
	for attempt := 0; attempt < 6; attempt++ {
		verify, probeErr = deps.openSSH(ctx, probeReq)
		if probeErr == nil && verify != nil {
			return verify, nil
		}
		if errors.Is(probeErr, sshclient.ErrHostKeyChanged) {
			return failWithRollback(fmt.Errorf("%w: SSH 主机指纹已变更: %w", ErrSSHNotVerified, probeErr))
		}
		if ctx.Err() != nil {
			return failWithRollback(ctx.Err())
		}
		if attempt < 5 {
			if sleepErr := deps.sleep(ctx, time.Second); sleepErr != nil {
				return failWithRollback(sleepErr)
			}
		}
	}
	return failWithRollback(fmt.Errorf("workflow: 快速追加 Lite SSH 公钥后验证失败: %v", probeErr))
}

func uploadLiteSSHTree(ctx context.Context, tr Transport, host string, dropbearXZ []byte, authorizedLine string, replaceAllKeys bool) error {
	var done bool
	return uploadLiteSSHTreeTracked(ctx, tr, host, dropbearXZ, authorizedLine, replaceAllKeys, &done, nil)
}

func uploadLiteSSHTreeTracked(ctx context.Context, tr Transport, host string, dropbearXZ []byte, authorizedLine string, replaceAllKeys bool, dropbearXZDone *bool, hookSnap *liteHookSnapshot) error {
	return uploadLiteSSHTreeTrackedFor(ctx, tr, host, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}), dropbearXZ, authorizedLine, replaceAllKeys, dropbearXZDone, hookSnap)
}

func uploadLiteSSHTreeTrackedFor(ctx context.Context, tr Transport, host string, l liteLayout, dropbearXZ []byte, authorizedLine string, replaceAllKeys bool, dropbearXZDone *bool, hookSnap *liteHookSnapshot) error {
	ctx = withLiteHTTPPullState(ctx)
	for _, dir := range []string{l.BaseDir, l.SSHDir} {
		if out, errOut, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+dir, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			if isRemoteNoSpaceError(out, errOut) {
				return fmt.Errorf("%w: 无法创建 %s（rc=%d%s）", ErrFlashFloor, dir, code, remoteErrDetail(out, errOut))
			}
			return fmt.Errorf("workflow: 无法创建 %s（rc=%d%s）", dir, code, remoteErrDetail(out, errOut))
		}
	}
	if dropbearXZDone == nil || !*dropbearXZDone {
		if err := uploadFileLite(ctx, tr, host, l.DropbearXZ, dropbearXZ, 0o644); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", l.DropbearXZ, err)
		}
		if dropbearXZDone != nil {
			*dropbearXZDone = true
		}
	}
	var authData []byte
	if replaceAllKeys {
		authData = []byte(strings.TrimSpace(authorizedLine) + "\n")
	} else {
		existing, _, readErr := readRemoteAuthorizedKeysFailClosed(ctx, tr, l.AuthorizedKeys)
		if readErr != nil {
			return readErr
		}
		authData = mergeAuthorizedKeys(existing, authorizedLine)
	}
	if err := uploadFileLite(ctx, tr, host, l.AuthorizedKeys, authData, 0o600); err != nil {
		return fmt.Errorf("workflow: 写入 %s 失败: %w", l.AuthorizedKeys, err)
	}
	statusFiles := []struct {
		path string
		data []byte
		perm uint32
	}{
		{l.SSHStartPath, []byte(l.sshStartScript()), 0o755},
		{l.SSHStopPath, []byte(l.sshStopScript()), 0o755},
		{l.MasterStartPath, []byte(l.masterStartScript()), 0o755},
		{l.MasterStopPath, []byte(l.masterStopScript()), 0o755},
	}
	for _, f := range statusFiles {
		if err := uploadFileLite(ctx, tr, host, f.path, f.data, f.perm); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", f.path, err)
		}
	}
	if l.PluginDaemonMode {
		if out, errOut, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+LitePluginDaemonHookDir, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("workflow: 无法创建 %s（rc=%d%s）", LitePluginDaemonHookDir, code, remoteErrDetail(out, errOut))
		}
		if err := uploadFileLite(ctx, tr, host, l.HookPath, []byte(l.pluginDaemonHookScript()), 0o755); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", l.HookPath, err)
		}
		if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf(
			"chmod 0700 %s && chmod 0600 %s && chmod 0755 %s %s %s %s %s && sync",
			l.SSHDir, l.AuthorizedKeys,
			l.SSHStartPath, l.SSHStopPath,
			l.MasterStartPath, l.MasterStopPath,
			l.HookPath,
		), liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("workflow: 设置 Lite SSH 权限失败（rc=%d）", code)
		}
		return nil
	}
	// Snapshot any pre-existing owdpts hook directory to tmpfs BEFORE creating
	// hook subdirs, reclaiming stock Wanchen, or overwriting .version/start.sh/
	// stop.sh so deploy failures roll back stock files intact and fresh installs
	// without an existing hook dir never snapshot an empty dir.
	if err := hookSnap.ensureBackedUp(ctx, tr); err != nil {
		return err
	}
	for _, dir := range []string{LiteHookDir, LiteHookDir + "/bin"} {
		if out, errOut, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+dir, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			if isRemoteNoSpaceError(out, errOut) {
				return fmt.Errorf("%w: 无法创建 %s（rc=%d%s）", ErrFlashFloor, dir, code, remoteErrDetail(out, errOut))
			}
			return fmt.Errorf("workflow: 无法创建 %s（rc=%d%s）", dir, code, remoteErrDetail(out, errOut))
		}
	}
	// Right before overwriting the owdpts hook scripts on mtd10 (640 KiB JFFS2),
	// reclaim any leftover stock Wanchen binary so borderline erase blocks cannot
	// hit ENOSPC mid-deploy even if a single small write probe succeeded.
	if _, err := reclaimStockOwdptsPayloadWithSnapshot(ctx, tr, nil, hookSnap); err != nil {
		return err
	}
	hookFiles := []struct {
		path string
		data []byte
		perm uint32
	}{
		{LiteHookDir + "/bin/.version", []byte(liteHookVersionContent), 0o644},
		{LiteHookDir + "/start.sh", []byte(liteHookStartScript), 0o755},
		{LiteHookDir + "/stop.sh", []byte(liteHookStopScript), 0o755},
	}
	for _, f := range hookFiles {
		if err := uploadFileLite(ctx, tr, host, f.path, f.data, f.perm); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", f.path, err)
		}
	}
	if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf(
		"chmod 0700 %s && chmod 0600 %s && chmod 0755 %s %s %s %s %s %s && sync",
		l.SSHDir, l.AuthorizedKeys,
		l.SSHStartPath, l.SSHStopPath,
		l.MasterStartPath, l.MasterStopPath,
		LiteHookDir+"/start.sh", LiteHookDir+"/stop.sh",
	), liteTelnetWriteTimeout); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("workflow: 设置 Lite SSH 权限失败（rc=%d）", code)
	}
	return nil
}

type stagedLiteArtifacts struct {
	daemonXZ        []byte
	caGZ            []byte
	adsGZ           []byte
	manifestVersion string
}

func stageLiteArtifacts(ctx context.Context, deps Deps, opts InstallOptions, emit ProgressFunc) (*stagedLiteArtifacts, error) {
	return stageLiteArtifactsForProfile(ctx, deps, opts, ztecfg.DeviceProfile{LitePlatform: true}, emit)
}

func stageLiteArtifactsForProfile(ctx context.Context, deps Deps, opts InstallOptions, profile ztecfg.DeviceProfile, emit ProgressFunc) (*stagedLiteArtifacts, error) {
	kind := firstNonEmpty(profile.LiteArtifactKind(), "zteplus-lite")
	wantName := firstNonEmpty(profile.LiteArtifactName(), "zteplus-lite-arm5.xz")

	caGZ, err := gzipBytes(CACertBundle())
	if err != nil {
		return nil, fmt.Errorf("workflow: 压缩 CA 证书失败: %w", err)
	}
	adsGZ, err := gzipBytes([]byte(starterAdsTxt))
	if err != nil {
		return nil, fmt.Errorf("workflow: 压缩初始广告规则失败: %w", err)
	}
	out := &stagedLiteArtifacts{
		caGZ:  caGZ,
		adsGZ: adsGZ,
	}
	if strings.TrimSpace(opts.ZteplusXZPath) != "" {
		raw, readErr := readInstallPackageForProduct(opts, kind)
		if readErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s: %w", opts.ZteplusXZPath, readErr)
		}
		if err := validateLiteXZ(raw, opts.ZteplusXZPath); err != nil {
			return nil, err
		}
		out.daemonXZ = raw
		return out, nil
	}
	if opts.ManifestURL != "" && deps.DownloadArtifact != nil {
		m, usedMirror, fetchErr := fetchManifestWithMirror(ctx, deps, opts.ManifestURL, opts, emit)
		if fetchErr != nil {
			return nil, fetchErr
		}
		entry, ok := m.pick(kind)
		if !ok {
			return nil, fmt.Errorf("workflow: 发布清单中没有 %s 产物（请升级发布清单或选择本地 %s）", kind, wantName)
		}
		if !isValidSHA256Hex(entry.SHA256) {
			return nil, fmt.Errorf("workflow: 发布清单中 %s 缺少有效的 64 位 SHA-256 校验值", kind)
		}
		entry.SHA256 = strings.ToLower(strings.TrimSpace(entry.SHA256))
		Emit(emit, StepUpload, TotalSteps, "下载 ZTEPlus-Lite 发布产物", entry.Name, LevelInfo, 18)
		data, _, dlErr := downloadArtifactWithMirror(ctx, deps, entry.URL, entry.SHA256, opts, usedMirror, emit)
		if dlErr != nil {
			return nil, fmt.Errorf("workflow: 下载 %s 失败: %w", entry.Name, dlErr)
		}
		if err := validateLiteXZ(data, entry.Name); err != nil {
			return nil, err
		}
		out.daemonXZ = data
		if v := strings.TrimSpace(firstNonEmpty(entry.Version, m.LiteVersion, m.Version)); v != "" && !strings.ContainsAny(v, "\r\n") {
			out.manifestVersion = v
		}
		return out, nil
	}
	return nil, fmt.Errorf("workflow: 缺少 %s 产物。请选择本地 %s，或配置 GitHub Releases 清单地址。", kind, wantName)
}

type litePreflightState struct {
	firmware          string
	badBlocks         int
	freeBefore        int64
	actualPeak        int64
	hasExistingConfig bool
	preserveAds       bool
	preserveConfig    bool
}

func runLiteInstallPreflight(
	ctx context.Context,
	tr Transport,
	profile ztecfg.DeviceProfile,
	configMode string,
	reservedBytes int64,
	staged *stagedLiteArtifacts,
	emit ProgressFunc,
) (*litePreflightState, error) {
	pf := &litePreflightState{}

	firmware := ""
	if out, _, code, err := tr.Run(ctx, "cat /proc/zte/verinfo/softVersion 2>/dev/null"); err == nil && code == 0 {
		firmware = strings.TrimSpace(out)
	}
	if firmware == "" {
		return nil, fmt.Errorf("workflow: 无法读取固件版本，拒绝安装")
	}
	minimum := firstNonEmpty(profile.FirmwareMin, FirmwareMin)
	if !firmwareAtLeast(firmware, minimum) {
		return nil, fmt.Errorf("workflow: 固件 %s 低于支持的基线 %s，拒绝安装", firmware, minimum)
	}
	pf.firmware = firmware
	Emit(emit, StepPreflight, TotalSteps, "固件检查通过（Lite Beta）", firmware, LevelInfo, 30)

	bad, badVerified, err := readNANDBadBlocks(ctx, tr)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 NAND 坏块计数: %w", err)
	}
	if !badVerified {
		return nil, fmt.Errorf("workflow: 未能读取任何 MTD NAND 坏块计数（/sys/class/mtd 不可读），拒绝按 0 坏块安装")
	}
	pf.badBlocks = bad
	if bad > MaxAllowedNANDBadBlocks {
		return nil, fmt.Errorf("workflow: 检测到 %d 个 NAND 坏块（超过 SPI-NAND 安全阈值 %d），拒绝安装", bad, MaxAllowedNANDBadBlocks)
	}
	if bad > 0 {
		Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过（含少量出厂坏块）",
			fmt.Sprintf("检测到 %d 个坏块（在 SPI-NAND 正常容差 ≤%d 内，JFFS2 会自动跳过）", bad, MaxAllowedNANDBadBlocks),
			LevelWarn, 35)
	} else {
		Emit(emit, StepPreflight, TotalSteps, "NAND 坏块检查通过", "0", LevelInfo, 35)
	}

	layout := liteLayoutFor(profile)
	cfgState, cfgErr := probeRemoteFileState(ctx, tr, layout.ConfigPath)
	if cfgErr != nil && configMode != "reset" {
		return nil, fmt.Errorf("workflow: 无法确认现有 Lite 配置状态，已中止以防误覆盖: %w", cfgErr)
	}
	if configMode != "reset" && cfgState != "exists" {
		if cfgState != "absent" {
			return nil, errors.New("Lite 配置为空，请先用工具箱修复")
		}
		for _, path := range []string{layout.BinaryXZ, layout.RecordPath, layout.BaseDir + "/rpkg-v1/slot.json", layout.PendingPath} {
			if state, e := probeRemoteFileState(ctx, tr, path); e != nil || state != "absent" {
				return nil, errors.New("现有 Lite 配置丢失，请先修复或明确选择重置配置")
			}
		}
	}
	if configMode == "preserve" && cfgState != "exists" {
		return nil, fmt.Errorf("workflow: 未检测到现有 ZTEPlus-Lite 配置，无法按保留配置模式修复")
	}
	adsState, adsErr := probeRemoteFileState(ctx, tr, layout.AdsGZPath)
	if adsErr != nil && configMode != "reset" {
		return nil, fmt.Errorf("workflow: 无法确认现有 Lite 广告规则状态，已中止以防误覆盖: %w", adsErr)
	}
	pf.hasExistingConfig = cfgState == "exists"
	pf.preserveAds = configMode != "reset" && (adsState == "exists" || adsState == "empty")
	pf.preserveConfig = pf.hasExistingConfig && configMode != "reset"
	hasExistingPanel := pf.hasExistingConfig || probeLitePanelInstalledFor(ctx, tr, layout)

	free, err := dfBytes(ctx, tr, layout.RootDir)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", layout.RootDir, err)
	}
	// No credit for the previous file's logical size, including on JFFS2.
	caPeak := int64(len(staged.caGZ)) * 2
	if caState, caErr := probeRemoteFileState(ctx, tr, layout.CAGZPath); caErr == nil {
		switch caState {
		case "absent":
			caPeak = int64(len(staged.caGZ))
		case "exists":
			if verifyRemoteMD5(ctx, tr, layout.CAGZPath, liteMD5Hex(staged.caGZ)) == nil {
				caPeak = 0
			}
		}
	}
	adsWriteLen := int64(len(staged.adsGZ))
	if pf.preserveAds {
		adsWriteLen = 0
	}
	pf.freeBefore = free
	pf.actualPeak = liteInstallFlashPeak(int64(len(staged.daemonXZ)), caPeak, adsWriteLen)
	effectiveFree := free - reservedBytes
	if effectiveFree-pf.actualPeak < FlashFloorBytes {
		if hasExistingPanel {
			return nil, fmt.Errorf("%w: %s 当前剩余 %s，不足以同时保留新旧两份安装包（需保持 ≥%s）；无需重置路由器，请先在工具箱执行「仅卸载面板」（保留 SSH）释放空间，再重新安装 ZTEPlus-Lite。注意：卸载会清空 Lite 配置与单槽插件，面板脱敏导出不含自定义 DoH 路径/令牌，请先单独记录关键配置并备份插件包",
				ErrFlashFloor, layout.RootDir, humanBytes(free), humanBytes(FlashFloorBytes))
		}
		if reservedBytes > 0 {
			return nil, fmt.Errorf("%w: %s 剩余 %s，扣除 Lite SSH（%s）与 ZTEPlus-Lite 峰值占用（%s）后仅剩 %s（底线 %s）",
				ErrFlashFloor, layout.RootDir, humanBytes(free), humanBytes(reservedBytes), humanBytes(pf.actualPeak),
				humanBytes(effectiveFree-pf.actualPeak), humanBytes(FlashFloorBytes))
		}
		return nil, fmt.Errorf("%w: %s 剩余 %s，ZTEPlus-Lite 峰值占用 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, layout.RootDir, humanBytes(free), humanBytes(pf.actualPeak),
			humanBytes(effectiveFree-pf.actualPeak), humanBytes(FlashFloorBytes))
	}
	Emit(emit, StepPreflight, TotalSteps, layout.RootDir+" 闪存预算通过",
		fmt.Sprintf("剩余 %s → 预计余量 %s", humanBytes(free), humanBytes(effectiveFree-pf.actualPeak)), LevelInfo, 40)
	return pf, nil
}

// buildLiteConfigJSON emits config.json matching src/zteplus/cmd/zteplus-lite/config.go.
func buildLiteConfigJSON() ([]byte, error) {
	cfg := map[string]any{
		"listen_http":        fmt.Sprintf("0.0.0.0:%d", ConsolePort),
		"listen_dns":         "0.0.0.0:1055",
		"dns_hijack":         true,
		"ipv6_dns_guard":     true,
		"upstream_preset":    "alidns-dot",
		"adblock_enabled":    true,
		"block_mode":         "zero",
		"allow_udp_fallback": true,
		"max_rules":          35000,
		"cache_size":         2048,
		"adblock_url":        "",
		"hosts":              map[string]string{},
		"whitelist":          []string{},
		"blacklist":          []string{},
		"wol_presets":        []any{},
		"lan_interface":      "br0",
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func defaultProbeLiteHealthHTTP(ctx context.Context, host string, port int, timeout time.Duration) error {
	_, err := liteHealthVersionFunc(ctx, host, port, timeout)
	return err
}

func defaultProbeLiteHealthVersion(ctx context.Context, host string, port int, timeout time.Duration) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	url := fmt.Sprintf("http://%s/api/health", net.JoinHostPort(host, strconv.Itoa(port)))
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4097))
	var health struct {
		OK         bool   `json:"ok"`
		Version    string `json:"version"`
		DNSRunning bool   `json:"dns_running"`
	}
	if readErr != nil || len(body) > 4096 || resp.StatusCode != http.StatusOK || json.Unmarshal(body, &health) != nil || !health.OK || !health.DNSRunning || !liteVersionValid(health.Version) {
		return "", errors.New("Lite 健康检查未确认版本与 DNS 运行状态")
	}
	return health.Version, nil
}

func liteVersionValid(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '+') {
			return false
		}
	}
	return true
}

// installZTEPlusLite installs ZTEPlus-Lite (Beta) onto /status/zteplus-lite on
// LitePlatform models (e.g. ZXHN E2631). It never downloads or requires optional packages.
func installZTEPlusLite(
	ctx context.Context,
	req Request,
	deps Deps,
	opts InstallOptions,
	profile ztecfg.DeviceProfile,
	backup *BackupResult,
	emit ProgressFunc,
) (res *InstallResult, retErr error) {
	layout := liteLayoutFor(profile)
	configMode := strings.ToLower(strings.TrimSpace(opts.ConfigMode))
	host := req.HostOrDefault()
	res = &InstallResult{
		PluginInfoRow: -1,
		ConsoleURL:    fmt.Sprintf("http://%s:%d/", host, ConsolePort),
		BackupDir:     backup.Dir,
	}

	staged, err := stageLiteArtifactsForProfile(ctx, deps, opts, profile, emit)
	if err != nil {
		return nil, err
	}

	tr, sshErr := deps.openSSH(ctx, req)
	if errors.Is(sshErr, sshclient.ErrHostKeyChanged) {
		return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，已中止安装（拒绝回退到明文 Telnet）: %w", sshErr)
	}
	var (
		pf               *litePreflightState
		originalSwitches map[string]string
		preExistingSSH   = true
	)
	existingSSH := sshErr == nil && tr != nil
	if !existingSSH {
		if !opts.SetupSSHIfNeeded {
			return nil, fmt.Errorf("workflow: 安装 ZTEPlus-Lite 需要可用的 SSH（勾选“自动固化 SSH”即可一键完成）: %v", sshErr)
		}
		archLabel := "ARMv5"
		if profile.StaticDropbearARM64 {
			archLabel = "ARM64"
		}
		Emit(emit, StepSSH, TotalSteps, fmt.Sprintf("SSH 尚不可用，先自动固化静态 %s Dropbear（Beta）", archLabel), "", LevelInfo, 20)
		var preflightErr error
		sshRes, setupErr := setupSSHLiteCore(ctx, req, deps, opts.SSHOptions, profile, backup, func(ctx context.Context, write Transport, _, sshSteady int64) error {
			var err error
			// Use SSH steady-state footprint: Lite preflight evaluates flash space
			// remaining after SSH finishes writing and removes its transient .tmp files.
			// SSH itself still enforces its own transient sshPeak floor inside setupSSHLiteCore.
			pf, err = runLiteInstallPreflight(ctx, write, profile, configMode, sshSteady, staged, emit)
			if err != nil {
				preflightErr = err
				return err
			}
			return nil
		}, emit)
		if preflightErr != nil {
			return nil, preflightErr
		}
		if setupErr != nil {
			return nil, fmt.Errorf("workflow: 自动固化 Lite SSH 失败: %w", setupErr)
		}
		if sshRes != nil {
			res.KeyPath = sshRes.KeyPath
			res.KeyReused = sshRes.KeyReused
			res.UpgradeSwitches = sshRes.UpgradeSwitches
			res.SSHHostKeyFingerprint = sshRes.HostKeyFingerprint
			preExistingSSH = sshRes.PreExistingDir
			originalSwitches = cloneStringMap(sshRes.OriginalSwitches)
			if sshRes.KeyPath != "" {
				req.SSHKeyPath = sshRes.KeyPath
			}
			if sshRes.HostKeyFingerprint != "" {
				req.SSHHostKey = sshRes.HostKeyFingerprint
			}
		}
		tr, sshErr = deps.openSSH(ctx, req)
		if sshErr != nil || tr == nil {
			return nil, fmt.Errorf("workflow: 固化后仍无法登录 SSH: %v", sshErr)
		}
	}
	defer func() { _ = tr.Close() }()
	release, lockErr := acquireMaintenanceWithReconnect(ctx, tr, sshMaintenanceReconnect(req, tr, deps))
	if lockErr != nil {
		return nil, lockErr
	}
	defer release()
	if err := checkLitePendingFor(ctx, tr, layout); err != nil {
		return nil, err
	}
	if res.SSHHostKeyFingerprint == "" {
		if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
			res.SSHHostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
		}
	}

	if priorMeta, metaErr := readLiteCompanionMetaFor(ctx, tr, layout); metaErr == nil && priorMeta != nil {
		preExistingSSH = priorMeta.PreExistingSSH
		if len(originalSwitches) == 0 && len(priorMeta.OriginalSwitches) > 0 {
			originalSwitches = cloneStringMap(priorMeta.OriginalSwitches)
		}
	}

	if pf == nil {
		pf, err = runLiteInstallPreflight(ctx, tr, profile, configMode, 0, staged, emit)
		if err != nil {
			return nil, err
		}
	} else {
		free, dfErr := dfBytes(ctx, tr, layout.RootDir)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", layout.RootDir, dfErr)
		}

		pf.freeBefore = free
		if free-pf.actualPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: %s 剩余 %s，ZTEPlus-Lite 峰值占用 %s，安装后仅剩 %s（底线 %s）",
				ErrFlashFloor, layout.RootDir, humanBytes(free), humanBytes(pf.actualPeak),
				humanBytes(free-pf.actualPeak), humanBytes(FlashFloorBytes))
		}
	}

	res.Firmware = pf.firmware
	res.BadBlocks = pf.badBlocks
	res.FreeBefore = pf.freeBefore
	res.BudgetBytes = pf.actualPeak
	res.ConfigPreserved = pf.preserveConfig
	if existingSSH && opts.SSHOptions.LockUpgrade {
		before, err := readUpgradeSwitches(ctx, tr)
		if err != nil {
			return nil, err
		}
		saved, err := saveLocalUpgradeSwitchesOriginalForIdentity(req.WorkDirOrDefault(), host, res.SSHHostKeyFingerprint, profile.ID, pf.firmware, mergeSwitchOriginals(originalSwitches, before))
		if err != nil {
			return nil, fmt.Errorf("保存升级开关原值失败: %w", err)
		}
		originalSwitches = mergeSwitchOriginals(originalSwitches, saved)
		mergeOriginalSwitchesIntoLiteMetaForLayout(ctx, tr, host, layout, originalSwitches)
		locked, _, err := lockReadSwitches(ctx, tr, before)
		if err != nil {
			return nil, err
		}
		res.UpgradeSwitches = locked
	}
	res.PreExistingSSH = preExistingSSH
	res.OriginalSwitches = cloneStringMap(originalSwitches)

	version := liteDefaultVersion
	if staged.manifestVersion != "" {
		version = staged.manifestVersion
	}

	// Once stopped, no live configuration writer can race the journal.
	prior, err := probeRemoteFileState(ctx, tr, layout.BinaryXZ)
	if err != nil {
		return nil, err
	}
	direct, err := probeRemoteFileState(ctx, tr, layout.ConfigPath+".direct")
	if err != nil {
		return nil, err
	}
	caChanged := verifyRemoteMD5(ctx, tr, layout.CAGZPath, liteMD5Hex(staged.caGZ)) != nil
	Emit(emit, StepUpload, TotalSteps, "停止旧版 ZTEPlus-Lite（如正在运行）", "", LevelInfo, 50)
	if err := liteRunChecked(ctx, tr, layout.stopDaemonCmd(), "停止"); err != nil {
		return nil, err
	}
	cleanupRAM := fmt.Sprintf("rm -f %s %s %s %s", shellQuote(layout.RunDir+"/bin/zteplus-lite"), shellQuote(layout.RunDir+"/.zteplus-lite.md5"), shellQuote(layout.RunDir+"/ca-certificates.crt"), shellQuote(layout.RunDir+"/.ca.md5"))
	if err := liteRunChecked(ctx, tr, cleanupRAM, "清理运行副本"); err != nil {
		return nil, err
	}
	if err := prepareLiteUpgradeFor(ctx, tr, layout, pf, caChanged, configMode == "reset"); err != nil {
		return nil, err
	}
	commitStarted := false
	defer func() {
		if commitStarted {
			return
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
		defer cancel()
		if err := liteRestorePendingFor(rbCtx, tr, layout); err != nil {
			retErr = errors.Join(retErr, err)
			return
		}
		if prior == "exists" && direct == "absent" && pf.hasExistingConfig {
			if err := liteRunChecked(rbCtx, tr, cleanupRAM+" && /bin/sh "+layout.BinStartPath, "启动原版本"); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
	}()
	if direct != "absent" || configMode == "reset" {
		if err := liteCheckedUploadFor(ctx, tr, layout, layout.ConfigPath+".plugins-disabled", []byte("1"), 0600); err != nil {
			return nil, err
		}
		if err := liteRunChecked(ctx, tr, "sync && test -s "+layout.ConfigPath+".plugins-disabled", "保存插件禁启"); err != nil {
			return nil, err
		}
	}
	if err := stageAndInstallLiteBinaryFor(ctx, tr, layout, staged.daemonXZ); err != nil {
		return nil, err
	}
	if err := verifyRemoteLiteELF(ctx, tr, profile, layout.BinaryXZ); err != nil {
		return nil, err
	}
	res.Uploaded = append(res.Uploaded, layout.BinaryXZ)

	md5Line := []byte(fmt.Sprintf("%s  zteplus-lite.xz\n", liteMD5Hex(staged.daemonXZ)))
	type uploadItem struct {
		path string
		data []byte
		perm uint32
	}
	uploads := []uploadItem{
		{layout.BinMD5Path, md5Line, 0o644},
	}
	if caChanged {
		uploads = append(uploads, uploadItem{layout.CAGZPath, staged.caGZ, 0o644})
	} else {
		Emit(emit, StepUpload, TotalSteps, "CA 证书未变化，跳过重复写入闪存", layout.CAGZPath, LevelInfo, 62)
	}
	if !pf.preserveConfig {
		cfgJSON, cfgErr := buildLiteConfigJSON()
		if cfgErr != nil {
			return nil, cfgErr
		}
		uploads = append(uploads, uploadItem{layout.ConfigPath, cfgJSON, 0o600})

	}
	if !pf.preserveAds {
		uploads = append(uploads, uploadItem{layout.AdsGZPath, staged.adsGZ, 0o644})
	}
	uploads = append(uploads,
		uploadItem{layout.BinStartPath, []byte(layout.binStartScript(profile)), 0o755},
		uploadItem{layout.BinStopPath, []byte(layout.binStopScript()), 0o755},

		uploadItem{layout.MasterStopPath, []byte(layout.masterStopScript()), 0o755},
	)

	for _, u := range uploads {
		if err := liteCheckedUploadFor(ctx, tr, layout, u.path, u.data, u.perm); err != nil {
			return nil, fmt.Errorf("workflow: 上传 %s 失败: %w", u.path, err)
		}
		res.Uploaded = append(res.Uploaded, u.path)
	}
	if err := liteRunChecked(ctx, tr, "sync", "保存安装文件"); err != nil {
		return nil, err
	}
	Emit(emit, StepUpload, TotalSteps, "已上传 ZTEPlus-Lite（Beta）", fmt.Sprintf("%d 个文件", len(res.Uploaded)), LevelInfo, 70)

	if _, _, code, err := tr.Run(ctx, "/bin/sh "+layout.BinStartPath+" --check-candidate"); err != nil {
		return nil, err
	} else if code != 0 {
		return nil, fmt.Errorf("workflow: ZTEPlus-Lite 启动脚本失败（rc=%d）", code)
	}

	Emit(emit, StepPlugin, TotalSteps, "等待 ZTEPlus-Lite 控制台就绪", fmt.Sprintf(":%d/api/health", ConsolePort), LevelInfo, 85)
	ready := false
	var lastHTTPErr error
	for attempt := 0; attempt < 30; attempt++ {
		if deps.probe(ctx, host, ConsolePort, 1500*time.Millisecond) {
			if deps.Probe != nil && deps.ProbeConsoleHTTP == nil {
				ready = true
				break
			}
			if hVer, hErr := liteHealthVersionFunc(ctx, host, ConsolePort, 2*time.Second); hErr == nil {
				if hVer != "" {
					if staged.manifestVersion != "" && strings.TrimPrefix(hVer, "v") != strings.TrimPrefix(staged.manifestVersion, "v") {
						return nil, errors.New("Lite 运行版本与候选不一致")
					}
					version = hVer
				}
				ready = true
				break
			} else {
				lastHTTPErr = hErr
			}
		}
		if err := deps.sleep(ctx, time.Second); err != nil {
			return nil, err
		}
	}
	if !ready {
		if lastHTTPErr != nil {
			return nil, fmt.Errorf("workflow: ZTEPlus-Lite 健康检查失败（%s），请查看 /tmp/zteplus-lite/lite.log 与 %s", safeErr(lastHTTPErr), liteDaemonLogFile)
		}
		return nil, fmt.Errorf("workflow: ZTEPlus-Lite 未在 30 秒内就绪，请查看 /tmp/zteplus-lite/lite.log 与 %s", liteDaemonLogFile)
	}

	// Persist install-record.json on flash BEFORE final space verification and
	// commit so rollback can restore the previous record if post-write free
	// space drops below the 2.50 MiB floor (or df fails).
	rec := installRecord{
		SchemaVersion:         1,
		Product:               firstNonEmpty(profile.LiteArtifactKind(), "zteplus-lite"),
		Version:               version,
		CreatedAt:             timestamp(),
		Host:                  host,
		ProfileID:             profile.ID,
		Firmware:              res.Firmware,
		SSHHostKeyFingerprint: res.SSHHostKeyFingerprint,
		Mode:                  "lite_beta",
		BackupDir:             backup.Dir,
		PluginInfoRow:         -1,
		CreatedPaths:          []string{layout.BaseDir, layout.HookPath},
		ConfigPreserved:       res.ConfigPreserved,
		OriginalSwitches:      cloneStringMap(res.OriginalSwitches),
		PreExistingSSH:        preExistingSSH,
		PreExistingSSHDir:     preExistingSSH,
	}
	recData, mErr := json.MarshalIndent(rec, "", "  ")
	if mErr != nil {
		return nil, mErr
	}
	if err := liteCheckedUploadFor(ctx, tr, layout, layout.RecordPath, append(recData, '\n'), 0600); err != nil {
		return nil, err
	}

	after, dfErr := dfBytes(ctx, tr, layout.RootDir)
	if dfErr != nil {
		return nil, fmt.Errorf("workflow: 安装后无法读取 %s 剩余空间，已中止提交并回滚: %w", layout.RootDir, dfErr)
	}
	if after < FlashFloorBytes {
		return nil, fmt.Errorf("%w: 安装后 %s 实测剩余空间 %s 低于 %s 安全底线，已中止提交并回滚",
			ErrFlashFloor, layout.RootDir, humanBytes(after), humanBytes(FlashFloorBytes))
	}

	// An ambiguous acknowledgment is not permission to replay or undo.
	commitStarted = true
	if direct != "absent" {
		if err := liteRunChecked(ctx, tr, liteRetireDirectCmdFor(layout), "恢复管理"); err != nil {
			return nil, err
		}
	}
	if err := liteRunChecked(ctx, tr, liteCommitCmdFor(layout), "确认新版"); err != nil {
		return nil, err
	}
	if err := liteRunChecked(ctx, tr, "rm -rf "+layout.BaseDir+"/.previous && sync", "清理旧版"); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	}
	if free, err := dfBytes(ctx, tr, layout.RootDir); err == nil {
		after = free
	} else {
		res.Warnings = append(res.Warnings, "已确认升级，无法刷新清理后的闪存余量")
	}

	res.Installed = true
	res.Version = version
	res.FreeAfter = after
	if err := writeInstallRecordFile(backup.Dir, rec); err != nil {
		Emit(emit, StepVerify, TotalSteps, "写安装记录失败", safeErr(err), LevelWarn, 96)
	}
	Emit(emit, StepDone, TotalSteps, "ZTEPlus-Lite 安装完成（Beta）", res.ConsoleURL, LevelDone, 100)
	return res, nil
}

// restoreStockLite performs two-tier zero-residue recovery on LitePlatform
// devices without ever touching /UUPlugin/ stock files.
func restoreStockLite(
	ctx context.Context,
	req Request,
	deps Deps,
	opts RestoreOptions,
	profile ztecfg.DeviceProfile,
	verifyIdentity func(Transport) (ztecfg.DeviceProfile, bool, string, error),
	emit ProgressFunc,
) (*RestoreResult, error) {
	var (
		tr                 Transport
		telnetBootstrapped bool
		err                error
	)
	tr, err = deps.openSSH(ctx, req)
	if err != nil || tr == nil {
		if errors.Is(err, sshclient.ErrHostKeyChanged) {
			return nil, fmt.Errorf("workflow: SSH 主机指纹已变更，拒绝自动回退到明文 Telnet: %w", err)
		}
		if opts.AllowTelnetFallback && (req.WebPassword != "" || req.TelnetPassword != "") {
			Emit(emit, StepTelnet, TotalSteps, "本机暂无可用 SSH 私钥，开启临时通道执行 Lite 还原",
				"恢复完成后会自动关闭临时 Telnet", LevelInfo, 8)
			tr, telnetBootstrapped, err = openWriteTransport(ctx, req, deps, nil, emit)
			if err != nil || tr == nil {
				return nil, fmt.Errorf("workflow: 无法建立恢复通道: %v", err)
			}
		} else {
			return nil, fmt.Errorf("workflow: 恢复需要可用的 SSH: %v", err)
		}
	}
	defer func() { _ = tr.Close() }()
	if verifyIdentity != nil {
		if matched, matchedOK, _, idErr := verifyIdentity(tr); idErr != nil {
			return nil, idErr
		} else if matchedOK {
			profile = matched
		}
	}

	return finishLiteRestore(ctx, tr, req, deps, opts, profile, telnetBootstrapped, emit)
}

func finishLiteRestore(
	ctx context.Context,
	tr Transport,
	req Request,
	deps Deps,
	opts RestoreOptions,
	profile ztecfg.DeviceProfile,
	telnetBootstrapped bool,
	emit ProgressFunc,
) (*RestoreResult, error) {
	res, err := runLiteRestoreOverTransport(ctx, tr, req, deps, opts, profile, telnetBootstrapped, emit)
	if err != nil {
		return res, err
	}
	if res.Partial {
		Emit(emit, StepDone, TotalSteps, "Lite 恢复部分完成（存在告警）",
			strings.Join(res.Warnings, "；"), LevelWarn, 100)
		return res, nil
	}
	Emit(emit, StepDone, TotalSteps, "Lite 恢复完成",
		fmt.Sprintf("%s 档 · 执行 %d 步", opts.Tier, len(res.Executed)), LevelDone, 100)
	return res, nil
}

func restoreStockLiteWithConfig(
	ctx context.Context,
	tr Transport,
	req Request,
	deps Deps,
	opts RestoreOptions,
	profile ztecfg.DeviceProfile,
	webClient WebAPI,
	configBlob []byte,
	preflightWarnings []string,
	telnetBootstrapped bool,
	emit ProgressFunc,
) (*RestoreResult, error) {
	res := &RestoreResult{
		Tier:          opts.Tier,
		Warnings:      preflightWarnings,
		ConfigBinPath: opts.ConfigBinPath,
		SSHKept:       false,
	}
	upload := func() error {
		Emit(emit, StepUpload, TotalSteps, "正在上传纯净原厂 config.bin", filepath.Base(opts.ConfigBinPath), LevelInfo, 65)
		if err := webClient.UploadConfig(ctx, configBlob); err != nil {
			return fmt.Errorf("workflow: 导入配置备份被路由器拒绝: %w", err)
		}
		return nil
	}
	if tr == nil {
		if err := upload(); err != nil {
			return res, err
		}
		res.Executed = append(res.Executed, "上传并导入纯净原厂 config.bin")
	} else {
		clean, blocked, err := runLiteRestoreCore(ctx, tr, req, deps, opts, profile, telnetBootstrapped, emit, upload)
		res = clean
		res.ConfigBinPath = opts.ConfigBinPath
		res.Warnings = append(preflightWarnings, res.Warnings...)
		if err != nil {
			res.Partial = true
			return res, err
		}
		if blocked {
			return res, fmt.Errorf("workflow: Lite 清理存在残留或无法确认，已中止导入配置：%s", strings.Join(res.Warnings, "；"))
		}
	}
	Emit(emit, StepReboot, TotalSteps, "等待路由器重启（请勿断电）", "网络短暂断开约 1–2 分钟属正常现象", LevelInfo, 78)
	if waitErr := webClient.WaitForReboot(ctx, WebPort, emitRebootWaitProgress(emit, 78, 95)); waitErr != nil {
		res.Partial = true
		res.Warnings = append(res.Warnings, "等待路由器重启超时："+safeErr(waitErr))
		Emit(emit, StepReboot, TotalSteps, "等待重启超时", safeErr(waitErr), LevelWarn, 95)
	} else {
		res.Rebooted = true
	}
	if verifyTelnetPort(ctx, req.HostOrDefault(), false, deps) {
		res.TelnetClosed = true
	} else {
		res.TelnetClosed = false
		res.Partial = true
		warn := fmt.Sprintf("路由器重启后实测 Telnet 端口（:%d）仍处于开放状态，请检查导入的配置备份并手动关闭 Telnet", TelnetPort)
		res.Warnings = append(res.Warnings, warn)
		Emit(emit, StepTelnet, TotalSteps, "重启后 Telnet 端口仍开放", warn, LevelWarn, 96)
	}
	if res.Partial {
		Emit(emit, StepDone, TotalSteps, "原厂配置恢复部分完成（存在告警）",
			strings.Join(res.Warnings, "；"), LevelWarn, 100)
		return res, nil
	}
	Emit(emit, StepDone, TotalSteps, "原厂配置恢复完成", "纯净 config.bin 已导入并生效", LevelDone, 100)
	return res, nil
}

func runLiteRestoreOverTransport(
	ctx context.Context,
	tr Transport,
	req Request,
	deps Deps,
	opts RestoreOptions,
	profile ztecfg.DeviceProfile,
	telnetBootstrapped bool,
	emit ProgressFunc,
) (*RestoreResult, error) {
	res, _, err := runLiteRestoreCore(ctx, tr, req, deps, opts, profile, telnetBootstrapped, emit, nil)
	return res, err
}

func runLiteRestoreCore(
	ctx context.Context,
	tr Transport,
	req Request,
	deps Deps,
	opts RestoreOptions,
	profile ztecfg.DeviceProfile,
	telnetBootstrapped bool,
	emit ProgressFunc,
	upload func() error,
) (*RestoreResult, bool, error) {
	layout := liteLayoutFor(profile)
	res := &RestoreResult{Tier: opts.Tier, SSHKept: true}
	if opts.RestoreConfigBin != (upload != nil) {
		return res, true, errors.New("Lite 配置恢复缺少上传步骤，已中止")
	}
	var lockReconnect func(context.Context) (Transport, func(), error)
	if !telnetBootstrapped && opts.Tier != RestoreFull {
		lockReconnect = sshMaintenanceReconnect(req, tr, deps)
	}
	release, lockErr := acquireMaintenanceWithReconnect(ctx, tr, lockReconnect)
	if lockErr != nil {
		return res, true, lockErr
	}
	release = sync.OnceFunc(release)
	defer release()
	run := func(label, cmd string) error {
		if _, errOut, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("%s 失败（rc=%d）：%s", label, code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Executed = append(res.Executed, label)
		return nil
	}

	remoteRec, _ := readLiteInstallRecordFor(ctx, tr, layout)
	liteMeta, _ := readLiteCompanionMetaFor(ctx, tr, layout)

	var sshMeta *sshCompanionMeta
	if liteMeta != nil {
		sshMeta = &sshCompanionMeta{
			SchemaVersion:    liteMeta.SchemaVersion,
			CreatedAt:        liteMeta.CreatedAt,
			PreExistingSSH:   liteMeta.PreExistingSSH,
			OriginalSwitches: cloneStringMap(liteMeta.OriginalSwitches),
		}
	}
	_, ownership, originalSwitches := resolveRestoreRecords(ctx, tr, req, profile.ID, telnetBootstrapped, remoteRec, sshMeta)
	keepSSH, keepTitle, keepWarn := shouldKeepSSH(opts, ownership)

	// 1) Standard cleanup: stop zteplus-lite, flush DNS/guard chains, remove daemon files, keep SSH & hook.
	Emit(emit, StepPreflight, TotalSteps, "停止 ZTEPlus-Lite 并清理 DNS 防火墙链", "", LevelInfo, 25)
	if _, errOut, code, err := runLiteStopDaemonFor(ctx, tr, layout); err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("停止 zteplus-lite 失败（rc=%d）：%s", code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Partial = true
		res.Warnings = append(res.Warnings, "停止 zteplus-lite 未确认完成："+safeErr(err))
		Emit(emit, StepVerify, TotalSteps, "停止 zteplus-lite 出现告警", safeErr(err), LevelWarn, 30)
		return res, true, errors.New("无法确认 Lite 已停止，未删除任何配置或插件，已保留 SSH")
	}
	res.Executed = append(res.Executed, "停止 zteplus-lite")
	if _, errOut, code, err := runLiteFlushFirewall(ctx, tr); err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("清理 ZTEPLUS DNS 防火墙链 失败（rc=%d）：%s", code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Partial = true
		res.Warnings = append(res.Warnings, "清理 ZTEPLUS 防火墙链未确认完成："+safeErr(err))
		Emit(emit, StepVerify, TotalSteps, "清理防火墙链出现告警", safeErr(err), LevelWarn, 35)
	} else {
		res.Executed = append(res.Executed, "清理 ZTEPLUS DNS 防火墙链")
	}
	// Split file cleanup into bounded commands (< 350 B each) so Telnet
	// SSH-down recovery stays safely below E2631's ~1,024-byte line buffer.
	stdRemoveSteps := []string{
		fmt.Sprintf("rm -rf %s %s %s %s %s %s/proxy-nodes.json %s/.config.tmp.* %s/.proxy-nodes.tmp.*",
			layout.BinDir, layout.ConfigPath, layout.AdsGZPath, layout.CAGZPath, layout.RecordPath, layout.BaseDir, layout.BaseDir, layout.BaseDir),
		fmt.Sprintf("rm -rf %s/proxy-domains.txt %s/ads-live.txt %s/lite.log* %s/.feed.* %s/.proxy-feed.* %s/.ads-live.tmp.* %s/.proxy-domains.tmp.*",
			layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir),
		fmt.Sprintf("rm -rf %s/bin/zteplus-lite %s/.zteplus-lite.md5 %s/ca-certificates.crt %s/.ca.md5 %s %s %s /var/log/zteplus-lite.log*",
			layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir, liteSupScriptPath, liteSupPIDFile, liteDaemonPIDFile),
		fmt.Sprintf("rm -rf %s/.previous %s/rpkg-v1 %s/rpkg-v1 %s/.ctl %s/prev %s/stage %s.plugins-disabled %s.direct %s",
			layout.BaseDir, layout.BaseDir, layout.RunDir, layout.RunDir, layout.RunDir, layout.RunDir, layout.ConfigPath, layout.ConfigPath, layout.PendingPath),
		fmt.Sprintf("rm -rf %s.plugins-disabled.tmp %s.tmp %s.tmp %s.tmp %s.tmp %s.tmp %s.tmp %s.tmp && sync",
			layout.ConfigPath, layout.ConfigPath, layout.RecordPath, layout.CAGZPath, layout.AdsGZPath, layout.PendingPath, layout.MasterStartPath, layout.MasterStopPath),
	}
	for _, stepCmd := range stdRemoveSteps {
		if rmErr := run("移除 ZTEPlus-Lite 运行文件", stepCmd); rmErr != nil {
			res.Partial = true
			res.Warnings = append(res.Warnings, "移除 ZTEPlus-Lite 文件失败，已保留 SSH："+safeErr(rmErr))
			return res, false, fmt.Errorf("workflow: %w", rmErr)
		}
	}
	if err := run("核对 Lite 插件和禁启记录", "for p in "+layout.BaseDir+"/.previous "+layout.BaseDir+"/rpkg-v1 "+layout.RunDir+"/rpkg-v1 "+layout.ConfigPath+".plugins-disabled "+layout.PendingPath+" "+layout.ConfigPath+".direct "+layout.BinDir+"; do [ ! -e \"$p\" ] && [ ! -L \"$p\" ] || exit 1; done"); err != nil {
		res.Partial = true
		return res, true, errors.New("Lite 插件残留检查未通过，已保留 SSH")
	}
	Emit(emit, StepPlugin, TotalSteps, "已卸载 ZTEPlus-Lite（SSH 保留）", layout.BaseDir, LevelInfo, 55)

	// Fail-closed residue gate BEFORE completing RestoreStandard or deleting SSH / closing Telnet in RestoreFull.
	residue, residueErr := checkLiteResidueFor(ctx, tr, layout)
	res.Residue = residue
	if residueErr != nil {
		res.Partial = true
		res.SSHKept = true
		res.TelnetClosed = false
		msg := "Lite 残留检查失败，为保护救援通道已保留 Lite SSH 与 Telnet：" + safeErr(residueErr)
		res.Warnings = append(res.Warnings, msg)
		Emit(emit, StepVerify, TotalSteps, "Lite 残留检查失败，已保留救援通道", safeErr(residueErr), LevelWarn, 62)
		return res, true, nil
	}
	if len(residue) > 0 {
		res.Partial = true
		res.SSHKept = true
		res.TelnetClosed = false
		msg := fmt.Sprintf("检测到 Lite 残留项（%s），为保护救援通道已保留 Lite SSH 与 Telnet", strings.Join(residue, ", "))
		res.Warnings = append(res.Warnings, msg)
		Emit(emit, StepSSH, TotalSteps, "检测到 Lite 残留，已保留救援通道", strings.Join(residue, ", "), LevelWarn, 65)
		return res, true, nil
	}

	if opts.Tier == RestoreStandard {
		if telnetBootstrapped {
			if _, err := disableTelnetOverTelnetProfile(ctx, tr, profile, emit); err == nil {
				release()
				res.TelnetClosed = verifyTelnetPort(ctx, req.HostOrDefault(), false, deps)
			} else {
				res.Warnings = append(res.Warnings, "关闭临时 Telnet 失败："+safeErr(err))
				res.Partial = true
			}
		}
		return res, false, nil
	}

	// 2) Full cleanup: inspect ownership while the transport is still available. A factory hook
	// must survive even when the user explicitly removes pre-existing SSH.
	ownedHook := false
	if !keepSSH {
		if layout.PluginDaemonMode {
			state, hkErr := inspectPluginDaemonHook(ctx, tr, layout)
			if hkErr != nil {
				return res, true, fmt.Errorf("无法确认 %s 挂钩归属，已中止: %w", layout.HookPath, hkErr)
			}
			ownedHook = state == "owned"
		} else {
			out, _, code, err := tr.Run(ctx, "test -f "+LiteHookDir+"/start.sh && echo yes || echo no")
			if err != nil || code != 0 || (strings.TrimSpace(out) != "yes" && strings.TrimSpace(out) != "no") {
				return res, true, errors.New("无法确认 Lite 挂钩状态，已中止")
			}
			if strings.TrimSpace(out) == "yes" {
				data, err := downloadFileLite(ctx, tr, LiteHookDir+"/start.sh")
				if err != nil {
					return res, true, fmt.Errorf("无法确认 Lite 挂钩归属: %w", err)
				}
				ownedHook = string(data) == liteHookStartScript
			}
		}
	}
	if upload != nil {
		// Upload while the maintenance lock, SSH tree and DB startup flag are intact.
		if err := upload(); err != nil {
			res.Partial = true
			out, _, code, probeErr := tr.Run(ctx, "test -f "+layout.DropbearXZ+" && echo yes || echo no")
			res.SSHKept = !telnetBootstrapped && probeErr == nil && code == 0 && strings.TrimSpace(out) == "yes"
			return res, false, err
		}
		res.Executed = append(res.Executed, "上传并导入纯净原厂 config.bin")
	} else {
		// Restore original silent-upgrade switches + UU toggle (if applicable).
		if len(originalSwitches) > 0 {
			if restored, swErr := restoreUpgradeSwitches(ctx, tr, originalSwitches); swErr != nil {
				res.Partial = true
				res.Warnings = append(res.Warnings, "恢复原厂静默升级开关失败，已保留 SSH："+safeErr(swErr))
				return res, false, fmt.Errorf("workflow: 恢复原厂静默升级开关失败: %w", swErr)
			} else if len(restored) > 0 {
				res.RestoredSwitches = restored
				res.Executed = append(res.Executed, "恢复原厂静默升级开关")
			}
		}
		if !layout.PluginDaemonMode && liteMeta != nil && liteMeta.OriginalUUEnable == "1" {
			if qd := readQDCfgFields(ctx, tr); qd["QdUUplugindEnable"] == "0" {
				if _, _, code, err := runWithMinTimeout(ctx, tr, "sendcmd 1 DB set QDCfg 0 QdUUplugindEnable 1 && sendcmd 1 DB save && sync", liteTelnetWriteTimeout); err == nil && code == 0 {
					res.Executed = append(res.Executed, "恢复原厂 UU 插件开关")
				} else {
					res.Partial = true
					res.Warnings = append(res.Warnings, "恢复原厂 UU 插件开关失败")
				}
			}
		}
	}
	stopDropbear := false
	if keepSSH {
		res.SSHKept = true
		if keepWarn != "" {
			res.Warnings = append(res.Warnings, keepWarn)
		}
		Emit(emit, StepSSH, TotalSteps, keepTitle, keepWarn, LevelWarn, 70)
	} else {
		paths := layout.BaseDir + " " + layout.RunDir + " /var/log/zteplus-lite.log* /var/log/zteplus-lite-ssh.log*"
		if ownedHook {
			if layout.PluginDaemonMode {
				if symErr := restoreStockPluginDaemonSymlink(ctx, tr, layout); symErr != nil {
					res.Partial = true
					if upload == nil {
						return res, false, fmt.Errorf("恢复原厂 %s 软链失败，已保留 SSH: %w", layout.HookPath, symErr)
					}
					res.Warnings = append(res.Warnings, "配置已接受，重启前未能恢复原厂 pluginDaemon 软链："+safeErr(symErr))
				} else {
					res.Executed = append(res.Executed, "恢复原厂 pluginDaemon 软链")
				}
			} else {
				if upload == nil {
					target := "0"
					if liteMeta != nil && liteMeta.OriginalOwdptsEnable != "" {
						target = liteMeta.OriginalOwdptsEnable
					}
					if err := setLiteAutostart(ctx, tr, target); err != nil {
						res.Partial = true
						return res, false, fmt.Errorf("恢复 owdpts 自启开关失败，已保留 SSH: %w", err)
					}
					res.Executed = append(res.Executed, "恢复 OwdptsplugindEnable 自启开关")
				}
				paths = LiteHookDir + " " + paths
			}
		}
		res.SSHKept = false
		if rmErr := run("移除 Lite SSH 与工具箱挂钩", "rm -rf "+paths+" && sync"); rmErr != nil {
			res.Partial = true
			if upload == nil {
				return res, false, rmErr
			}
			res.Warnings = append(res.Warnings, "配置已接受，重启前未能确认 Lite SSH 清理完成："+safeErr(rmErr))
			return res, false, nil
		}
		stopDropbear = true
		Emit(emit, StepSSH, TotalSteps, "已移除 Lite SSH 与自启挂钩", "", LevelInfo, 75)
	}

	if opts.RestoreConfigBin {
		// The accepted stock configuration supplies the DB and triggers reboot.
		return res, false, nil
	}

	// Close Telnet DB switches while transport is still alive.
	if _, err := applyTelnetSendcmd(ctx, tr, false, telnetBootstrapped, profile, emit); err != nil {
		res.TelnetClosed = false
		res.Partial = true
		res.Warnings = append(res.Warnings, "关闭 Telnet 失败："+safeErr(err))
		return res, false, fmt.Errorf("workflow: 关闭 Telnet 失败: %w", err)
	}
	res.Executed = append(res.Executed, "关闭明文 Telnet")

	if opts.RebootAfter {
		Emit(emit, StepReboot, TotalSteps, "正在重启路由器（请勿断电）", "网络与 Wi-Fi 将短暂中断约 1–2 分钟", LevelInfo, 78)
		_ = run("重启路由器", "(setsid /bin/sh -c 'sleep 1; sync; /sbin/reboot 2>/dev/null || reboot 2>/dev/null' </dev/null >/dev/null 2>&1 &)")
		release()
		_ = tr.Close()
		res.TelnetClosed = true
		if web, webErr := deps.newWeb(req); webErr == nil {
			defer web.CloseIdleConnections()
			if wErr := web.WaitForReboot(ctx, WebPort, emitRebootWaitProgress(emit, 80, 95)); wErr != nil {
				res.Partial = true
				res.Warnings = append(res.Warnings, "等待路由器重启超时："+safeErr(wErr))
			} else {
				res.Rebooted = true
			}
		} else {
			_ = deps.sleep(ctx, 3*time.Second)
		}
		host := req.HostOrDefault()
		if stopDropbear && !verifyPortClosed(ctx, host, SSHPort, deps) {
			res.Partial = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("重启后仍检测到 SSH 端口（:%d）开放", SSHPort))
		}
		if !verifyTelnetPort(ctx, host, false, deps) {
			res.TelnetClosed = false
			res.Partial = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("重启后仍检测到 Telnet 端口（:%d）开放", TelnetPort))
		}
	} else {
		if stopDropbear {
			_ = run("停止 dropbear", stopLiteDropbearCmd(!telnetBootstrapped))
		}
		release()
		_ = tr.Close()
		if stopDropbear || telnetBootstrapped {
			_ = deps.sleep(ctx, 1500*time.Millisecond)
		}
		host := req.HostOrDefault()
		if stopDropbear && !verifyPortClosed(ctx, host, SSHPort, deps) {
			res.Partial = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("已清理闪存中的 Lite SSH，但内存中仍在监听 :%d（重启后彻底关闭）", SSHPort))
		}
		if !verifyTelnetPort(ctx, host, false, deps) {
			res.TelnetClosed = false
			res.Partial = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("已关闭数据库中的 Telnet，但内存中仍监听 :%d（重启后彻底关闭）", TelnetPort))
		} else {
			res.TelnetClosed = true
		}
	}
	return res, false, nil
}

// litePanelArtifactPaths lists every flash path owned by the ZTEPlus-Lite panel
// (explicitly excluding /status/zteplus-lite/ssh and the owdpts SSH wrapper so
// SSH-only installs still report Installed=false).
var litePanelArtifactPaths = []string{
	LiteBinDir,
	LiteConfigPath,
	LiteRecordPath,
	LiteAdsGZPath,
	LiteCAGZPath,
	LiteDir + "/.previous",
	LiteDir + "/rpkg-v1",
	litePendingPath,
	LiteConfigPath + ".direct",
}

func litePanelResidueProbeCmd() string {
	// Keep compact (< 384 B unframed, < 480 B framed) for E2631 BusyBox Telnet.
	// Legacy SSH-only installs pre-created an empty /status/zteplus-lite/bin dir;
	// treat bin as panel presence only when non-empty, symlinked, or non-directory.
	rels := make([]string, 0, len(litePanelArtifactPaths)+2)
	prefix := LiteDir + "/"
	binRel := strings.TrimPrefix(LiteBinDir, prefix)
	for _, p := range litePanelArtifactPaths {
		rel := strings.TrimPrefix(p, prefix)
		if rel == binRel {
			continue
		}
		rels = append(rels, rel)
	}
	rels = append(rels, binRel+"/*", binRel+"/.[!.]*", binRel+"/..?*")
	return "cd " + LiteDir + " 2>/dev/null||{ echo no;exit 0;};for p in " + strings.Join(rels, " ") +
		`;do [ -e "$p" ]||[ -L "$p" ]&&{ echo yes;exit 0;};done;[ -L ` + binRel + ` ]||{ [ -e ` + binRel + ` ]&&[ ! -d ` + binRel + ` ];}&&echo yes||echo no`
}

func probeLitePanelInstalled(ctx context.Context, tr Transport) bool {
	return probeLitePanelInstalledFor(ctx, tr, liteLayoutFor(ztecfg.DeviceProfile{LitePlatform: true}))
}

func probeLitePanelInstalledFor(ctx context.Context, tr Transport, l liteLayout) bool {
	if tr == nil {
		return false
	}
	if out, _, code, err := tr.Run(ctx, "test -f "+shellQuote(l.BinaryXZ)+" && echo yes || echo no"); err == nil && code == 0 && strings.TrimSpace(out) == "yes" {
		return true
	}
	if out, _, code, err := tr.Run(ctx, l.panelResidueProbeCmd()); err == nil && code == 0 && strings.TrimSpace(out) == "yes" {
		return true
	}
	return false
}

// collectLiteSSHFacts augments InspectResult with Lite-specific facts from
// /status (owdpts) or /tmpapp (plugindaemon) after Inspect identifies a
// LitePlatform router over SSH.
func collectLiteSSHFacts(ctx context.Context, tr Transport, res *InspectResult) {
	collectLiteSSHFactsForProfile(ctx, tr, ztecfg.DeviceProfile{LitePlatform: true}, res)
}

func collectLiteSSHFactsForProfile(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile, res *InspectResult) {
	layout := liteLayoutFor(profile)
	// Replace generic /Plugin free-space fact with authoritative Lite flash reading.
	filtered := res.Facts[:0]
	for _, f := range res.Facts {
		if f.Name == "/Plugin 剩余" || f.Name == "PluginInfo 行数" || f.Name == "相关进程" {
			continue
		}
		filtered = append(filtered, f)
	}
	res.Facts = filtered

	addFact := func(name, value string, ok bool, note string) {
		res.Facts = append(res.Facts, SSHFact{Name: name, Value: value, OK: ok, Note: note})
	}
	if free, err := dfBytes(ctx, tr, layout.RootDir); err == nil {
		res.PluginFree = free
		addFact(layout.RootDir+" 剩余", humanBytes(free), free >= FlashFloorBytes, "Lite Beta 闪存分区")
	} else {
		addFact(layout.RootDir+" 剩余", "读取失败", false, safeErr(err))
	}
	res.ZTEPlus.Installed = probeLitePanelInstalledFor(ctx, tr, layout)
	if res.ZTEPlus.Installed {
		if rec, recErr := readLiteInstallRecordFor(ctx, tr, layout); recErr == nil && rec != nil {
			res.ZTEPlus.Version = strings.TrimSpace(rec.Version)
		}
	}
	if layout.PluginDaemonMode {
		if state, err := inspectPluginDaemonHook(ctx, tr, layout); err != nil {
			addFact("pluginDaemon 自启挂钩", "读取失败", false, safeErr(err))
		} else {
			switch state {
			case "owned":
				addFact("pluginDaemon 自启挂钩", "已挂载（ZTEPlus-Lite）", true, layout.HookPath)
			case "stock", "absent":
				addFact("pluginDaemon 自启挂钩", "原厂软链（未启用）", true, layout.HookPath)
			default:
				addFact("pluginDaemon 自启挂钩", "第三方脚本占用", false, layout.HookPath)
			}
		}
	} else if qd := readQDCfgFields(ctx, tr); len(qd) > 0 {
		owdptsVal := firstNonEmpty(qd["OwdptsplugindEnable"], "?")
		addFact("QDCfg.OwdptsplugindEnable", owdptsVal, owdptsVal == "1", "Lite 自启挂钩")
		if uuVal := qd["QdUUplugindEnable"]; uuVal != "" {
			addFact("QDCfg.QdUUplugindEnable", uuVal, true, "原厂 UU 插件开关")
		}
	}
	if out, _, code, err := tr.Run(ctx, "ps 2>/dev/null | grep -E 'zteplus-lite|dropbear' | grep -v grep"); err == nil && code == 0 {
		addFact("相关进程", strconv.Itoa(len(nonEmptyLines(out))), true, "")
	}
}
