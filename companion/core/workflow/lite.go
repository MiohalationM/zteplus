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
	liteDropbearXZPath     = LiteSSHDir + "/dropbear.xz"
	liteAuthorizedKeysPath = LiteSSHDir + "/authorized_keys"
	liteHostKeyPath        = LiteSSHDir + "/host_ed25519"
	liteSSHStartPath       = LiteSSHDir + "/start.sh"
	liteSSHStopPath        = LiteSSHDir + "/stop.sh"
	liteMasterStartPath    = LiteDir + "/start.sh"
	liteMasterStopPath     = LiteDir + "/stop.sh"
	liteBinStartPath       = LiteBinDir + "/start.sh"
	liteBinStopPath        = LiteBinDir + "/stop.sh"
	litePendingPath        = LiteConfigPath + ".pending"
	liteBinMD5Path         = LiteBinaryXZ + ".md5"
	liteDropbearPIDFile    = "/var/run/dropbear-lite.pid"
	liteDaemonPIDFile      = "/var/run/zteplus-lite.pid"
	liteSupPIDFile         = "/var/run/zteplus-lite-sup.pid"
	liteSupScriptPath      = LiteRunDir + "/supervise.sh"
	liteSSHLogFile         = "/var/log/zteplus-lite-ssh.log"
	liteDaemonLogFile      = "/var/log/zteplus-lite.log"
	liteDefaultVersion     = "0.1.0-beta"
	liteMaxXZBytes         = 1_730_150 // 1.65 MiB cap blocks accidental ARM64 zteplus.xz uploads while keeping /status >= 2.50 MiB
	liteMaxRawChunkBytes   = 256
	liteMaxEscChunkBytes   = 512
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
PIDFILE=/var/run/dropbear-lite.pid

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

md5_of() {
    line=$(md5sum "$1" 2>/dev/null || /lxc/lxclower/bin/busybox md5sum "$1" 2>/dev/null) || return 1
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

detect_lan_ip() {
    _ip=$(ifconfig br0 2>/dev/null | sed -n 's/.*inet addr:\([0-9.]*\).*/\1/p' | sed '/^0\.0\.0\.0$/d' | sed -n 1p)
    [ -n "$_ip" ] || _ip=$(ifconfig br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\).*/\1/p' | sed '/^0\.0\.0\.0$/d' | sed -n 1p)
    [ -n "$_ip" ] || _ip=$(ip -4 addr show br0 2>/dev/null | sed -n 's/.*inet \([0-9.]*\)\/.*/\1/p' | sed '/^0\.0\.0\.0$/d' | sed -n 1p)
    printf '%s' "$_ip"
}

start_dropbear() {
    _lip="$1"
    running && return 0
    rm -f "$PIDFILE"
    HOME=/root setsid /bin/sh -c 'echo "$$" > "$1"; shift; exec "$@"' _ "$PIDFILE" "$RUN/dropbear" \
        -r "$BASE/host_ed25519" \
        -D "$BASE" \
        -p "$_lip:22" -p 127.0.0.1:22 \
        -P "$PIDFILE" \
        -s </dev/null >/dev/null 2>&1 &
    echo "dropbear: start requested on $_lip:22 (pid $!)"
}

if [ "$1" = "--wait-lan" ]; then
    {
        WAIT=0
        LANIP=""
        while [ "$WAIT" -lt 90 ]; do
            [ -x "$RUN/dropbear" ] && [ -s "$BASE/authorized_keys" ] || exit 0
            running && exit 0
            LANIP=$(detect_lan_ip)
            [ -n "$LANIP" ] && break
            WAIT=$((WAIT + 1))
            sleep 2
        done
        [ -x "$RUN/dropbear" ] && [ -s "$BASE/authorized_keys" ] || exit 0
        running && exit 0
        if [ -z "$LANIP" ]; then
            LANIP=192.168.5.1
            echo "dropbear: br0 IPv4 still absent after deferred wait; falling back to $LANIP"
        fi
        start_dropbear "$LANIP"
    } >>"$LOG" 2>&1
    exit 0
fi

[ -d /var/log ] || mkdir -p /var/log
mkdir -p "$RUN"
rotate_log "$LOG"

sync_dev_nodes() (
    src_dir="$1"
    dst_dir="$2"
    for s in "$src_dir"/*; do
        [ -e "$s" ] || [ -L "$s" ] || continue
        name=${s##*/}
        [ "$name" = "pts" ] && continue
        d="$dst_dir/$name"
        if [ -d "$s" ] && [ ! -L "$s" ]; then
            [ -L "$d" ] && continue
            if [ ! -e "$d" ]; then
                cp -a "$s" "$d" 2>/dev/null
            elif [ -d "$d" ]; then
                sync_dev_nodes "$s" "$d"
            fi
        elif [ ! -e "$d" ] && [ ! -L "$d" ]; then
            cp -a "$s" "$d" 2>/dev/null
        fi
    done
)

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
        DEVTMP="/var/run/.zteplus-devtmp-$$"
        mkdir -p "$DEVTMP" 2>/dev/null
        if mount -t devtmpfs devtmpfs "$DEVTMP" 2>/dev/null; then
            sync_dev_nodes /dev "$DEVTMP"
            [ -d "$DEVTMP/pts" ] || mkdir -p "$DEVTMP/pts" 2>/dev/null
            mount -t devtmpfs devtmpfs /dev 2>/dev/null
            umount "$DEVTMP" 2>/dev/null
        else
            mount -t devtmpfs devtmpfs /dev 2>/dev/null
        fi
        rmdir "$DEVTMP" 2>/dev/null
        [ -d /dev/pts ] || mkdir -p /dev/pts 2>/dev/null
        mount -t devpts devpts /dev/pts 2>/dev/null
    fi
    if grep ' /dev devtmpfs ' /proc/mounts >/dev/null 2>&1 && { [ ! -e /dev/boardcfg ] || [ ! -e /dev/switch_dev ]; }; then
        ORIGROOT="/var/run/.zteplus-origroot-$$"
        mkdir -p "$ORIGROOT" 2>/dev/null
        if mount -o bind / "$ORIGROOT" 2>/dev/null; then
            [ -d "$ORIGROOT/dev" ] && sync_dev_nodes "$ORIGROOT/dev" /dev
            umount "$ORIGROOT" 2>/dev/null
        fi
        rmdir "$ORIGROOT" 2>/dev/null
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
            LANIP=$(detect_lan_ip)
            [ -n "$LANIP" ] && break
            WAIT=$((WAIT + 1))
            sleep 1
        done
        if [ -n "$LANIP" ]; then
            start_dropbear "$LANIP"
        else
            # Some models (e.g. ZXSLC SR6211) invoke owdplugind before br0 receives
            # its IPv4 address. Detach a LAN-only waiter via setsid so start.sh
            # does not block zteplus-lite and Dropbear never binds wildcard :22.
            echo "dropbear: br0 IPv4 not ready after 60s; deferring LAN-only start"
            setsid /bin/sh "$BASE/start.sh" --wait-lan </dev/null >>"$LOG" 2>&1 &
        fi
    fi
} >>"$LOG" 2>&1
`

const liteSSHStopScript = `#!/bin/sh
export PATH=/sbin:/bin:/usr/sbin:/usr/bin
PIDFILE=/var/run/dropbear-lite.pid

is_lite_dropbear_pid() {
    p="$1"
    mode="$2"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    if [ "$mode" = "pidfile" ]; then
        case "$arg0" in
            /tmp/zteplus-lite/bin/dropbear|*/dropbear|dropbear) return 0 ;;
        esac
    else
        case "$arg0" in
            /tmp/zteplus-lite/bin/dropbear) return 0 ;;
        esac
    fi
    return 1
}

signal_lite_dropbear() {
    sig="$1"
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        is_lite_dropbear_pid "$pid" pidfile && kill "$sig" "$pid" 2>/dev/null || true
    fi
    for pid in $(pgrep -f '[/]tmp/zteplus-lite/bin/dropbear' 2>/dev/null); do
        is_lite_dropbear_pid "$pid" exact && kill "$sig" "$pid" 2>/dev/null || true
    done
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        is_lite_dropbear_pid "$pid" exact && kill "$sig" "$pid" 2>/dev/null || true
    done
}

signal_lite_dropbear -TERM
sleep 1
signal_lite_dropbear -KILL
rm -f "$PIDFILE"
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
WIN_START=$(date +%s 2>/dev/null || echo 0)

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
    NOW=$(date +%s 2>/dev/null || echo 0)
    case "$NOW" in ''|*[!0-9]*) NOW=0 ;; esac
    case "$WIN_START" in ''|*[!0-9]*) WIN_START=0 ;; esac
    if [ "$NOW" -gt 0 ] && [ "$WIN_START" -gt 0 ] && [ $((NOW - WIN_START)) -ge 120 ]; then
        WIN_START=$NOW
        RESTARTS=0
    fi
    RESTARTS=$((RESTARTS + 1))
    if [ "$RESTARTS" -gt 3 ]; then
        echo "[$(date)] lite-sup: exceeded 3 restarts in 120s window, staying fail-open" >>"$LOG" 2>&1
        rm -f "$SUPPID"
        exit 1
    fi
    sleep 2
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
	return liteCheckedUpload(ctx, tr, LiteBinaryXZ, data, 0644)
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
)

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
	if _, _, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+shellQuote(dir), liteTelnetWriteTimeout); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("workflow: 创建目录 %s 失败（rc=%d）", dir, code)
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
			_, _, curlCode, curlErr := runWithMinTimeout(ctx, tr, curlCmd, liteTelnetCurlTimeout)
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
			return tr.UploadBytes(ctx, remotePath, data, perm)
		}
	}

	// Firewall-proof fallback: POSIX octal-escaped printf chunk streaming.
	if !uploaded {
		if _, _, code, err := runWithMinTimeout(ctx, tr, ": > "+shellQuote(tmp), liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("workflow: 初始化临时文件 %s 失败（rc=%d）", tmp, code)
		}
		for _, chunk := range formatLitePrintfChunks(data) {
			cmd := fmt.Sprintf("printf '%s' >> %s", chunk, shellQuote(tmp))
			if _, _, code, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout); err != nil {
				_ = cleanupTmpIfAlive(err)
				return err
			} else if code != 0 {
				_ = cleanupTmpIfAlive(nil)
				return fmt.Errorf("workflow: printf 写入 %s 失败（rc=%d）", tmp, code)
			}
		}
		if err := verifyRemotePayloadWithBusyBox(ctx, tr, tmp, data, fallbackBusyBox); err != nil {
			_ = cleanupTmpIfAlive(err)
			return err
		}
	}

	if perm != 0 {
		if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf("chmod %04o %s", perm, shellQuote(tmp)), liteTelnetWriteTimeout); err != nil {
			_ = cleanupTmpIfAlive(err)
			return err
		} else if code != 0 {
			_ = cleanupTmpIfAlive(nil)
			return fmt.Errorf("workflow: chmod %s 失败（rc=%d）", tmp, code)
		}
	}
	if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf("mv -f %s %s", shellQuote(tmp), shellQuote(remotePath)), liteTelnetWriteTimeout); err != nil {
		_ = cleanupTmpIfAlive(err)
		return err
	} else if code != 0 {
		_ = cleanupTmpIfAlive(nil)
		return fmt.Errorf("workflow: mv %s -> %s 失败（rc=%d）", tmp, remotePath, code)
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
	raw, err := downloadFileLite(ctx, tr, LiteMetaPath)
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
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return uploadFileLite(ctx, tr, host, LiteMetaPath, append(data, '\n'), 0o600)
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
	raw, err := downloadFileLite(ctx, tr, LiteRecordPath)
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
	cmd := fmt.Sprintf(`[ -s %s ] && %s/bin/dropbearkey -y -f %s 2>/dev/null`,
		shellQuote(liteHostKeyPath), shellQuote(LiteRunDir), shellQuote(liteHostKeyPath))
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
	return `k() { for p in /proc/[0-9]*; do pid=${p#/proc/}; [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue; ` +
		`[ -r "$p/cmdline" ] || continue; arg0=$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null | sed -n 1p); ` +
		`case "$arg0" in [/]tmp/zteplus-lite/bin/dropbear) kill "$1" "$pid" 2>/dev/null || true ;; esac; done; }; ` +
		`k -TERM; sleep 1; k -KILL; rm -f ` + liteDropbearPIDFile
}

func stopLiteDropbearCmd(detached bool) string {
	if !detached {
		return stopLiteDropbearBody()
	}
	return "(setsid /bin/sh -c 'sleep 1; " + stopLiteDropbearBody() + "' </dev/null >/dev/null 2>&1 &)"
}

// Check the live process table, not a removable pidfile. Include the
// supervisor since it may otherwise launch another daemon during repair.
// BusyBox v1.17.2 on ZTE routers omits readlink and grep -x: fall back to
// `ls -l` for /proc/<pid>/exe when available, and match daemon, supervisor,
// and plugin cmdline arguments with POSIX case.
const liteStoppedCheck = `test -r /proc/self/cmdline || exit 1; tab=$(printf '\t'); for d in /proc/[0-9]*; do [ -d "$d" ] || continue; if command -v readlink >/dev/null 2>&1; then exe=$(readlink "$d/exe" 2>/dev/null); elif command -v ls >/dev/null 2>&1; then entry=$(ls -l "$d/exe" 2>/dev/null); case "$entry" in *" -> "*) exe=${entry#* -> };; *) exe=;; esac; else exe=; fi; case "$exe" in /tmp/zteplus-lite/bin/zteplus-lite*|*/rpkg-v1/*) exit 1;; esac; pid=${d##*/}; if [ "$pid" != "$$" ] && [ "$pid" != "$PPID" ] && [ -r "$d/cmdline" ]; then tr "\000" "\n" < "$d/cmdline" 2>/dev/null | sed -n "1,2p" | while IFS= read -r a || [ -n "$a" ]; do case "$a" in /tmp/zteplus-lite/supervise.sh|/tmp/zteplus-lite/bin/zteplus-lite) exit 1;; /*/rpkg-v1/*) case "$a" in *" "*|*"$tab"*) ;; *) exit 1;; esac;; esac; done || exit 1; fi; done; true`

func stopLiteDaemonBody() string {
	return `[ -x /status/zteplus-lite/bin/stop.sh ]&&/bin/sh /status/zteplus-lite/bin/stop.sh 2>/dev/null||:; ` +
		`B=/tmp/zteplus-lite; ` +
		`k(){ kill "$s" "$1" 2>/dev/null||:; }; ` +
		`ck(){ case "$1" in ""|*[!0-9]*) return 1;; esac; [ "$1" != "$$" ]&&[ "$1" != "$PPID" ]&&[ -r "/proc/$1/cmdline" ]; }; ` +
		`ks(){ ck "$1"||return; a=$(tr "\000" "\n"<"/proc/$1/cmdline" 2>/dev/null|sed -n "1,2p"); ` +
		`case "$(printf "%s\n" "$a"|sed -n 1p)" in $B/supervise.sh) k "$1";; /bin/sh|sh|*/sh) case "$(printf "%s\n" "$a"|sed -n 2p)" in $B/supervise.sh) k "$1";; esac;; esac; }; ` +
		`kp(){ s=$1; ` +
		`for p in $(cat /var/run/zteplus-lite-sup.pid 2>/dev/null) $(pgrep -f "[/]tmp/zteplus-lite/supervise.sh" 2>/dev/null); do ks "$p"; done; ` +
		`for p in $(cat /var/run/zteplus-lite.pid 2>/dev/null) $(pgrep -f "[/]tmp/zteplus-lite/bin/zteplus-lite" 2>/dev/null); do ck "$p"&&case "$(tr "\000" "\n"<"/proc/$p/cmdline" 2>/dev/null|sed -n 1p)" in $B/bin/zteplus-lite|*/zteplus-lite|zteplus-lite) k "$p";; esac; done; ` +
		`for d in /proc/[0-9]*; do p=${d#/proc/}; ck "$p"||continue; ks "$p"; ` +
		`case "$(tr "\000" "\n"<"$d/cmdline" 2>/dev/null|sed -n 1p)" in $B/bin/zteplus-lite|*/zteplus-lite|zteplus-lite) k "$p";; esac; done; }; ` +
		`kp -TERM; killall -TERM zteplus-lite 2>/dev/null||:; sleep 1; kp -KILL; killall -KILL zteplus-lite 2>/dev/null||:; rm -f /var/run/zteplus-lite-sup.pid /var/run/zteplus-lite.pid`
}

const liteStopScriptPath = "/tmp/zteplus-lite-stop.sh"

// liteStopRunCmd intentionally omits liteStoppedCheck so the outer `sh -c`
// cmdline never contains "/tmp/zteplus-lite/supervise.sh" — preventing even
// legacy pre-fix /status/zteplus-lite/bin/stop.sh (whose pgrep -f matched its
// own grandparent `sh -c`) from sending SIGTERM (rc=143) to the SSH shell.
func liteStopRunCmd() string {
	return "( /bin/sh " + liteStopScriptPath + "; rc=$?; rm -f " + liteStopScriptPath + "; exit $rc )"
}

func stopLiteDaemonCmd() string {
	return stopLiteDaemonBody() + "; " + liteStoppedCheck
}

// runLiteStopDaemon stages stopLiteDaemonBody() to tmpfs using uploadFileLite
// (SSH stdin or Telnet-safe printf chunks without base64/sha256sum) so the
// executed command stays safely under E2631's ~1,024-byte telnetd line buffer,
// then verifies stopped state in a separate command invocation.
func runLiteStopDaemon(ctx context.Context, tr Transport) (string, string, int, error) {
	script := []byte("#!/bin/sh\n" + stopLiteDaemonBody() + "\n")
	if err := uploadFileLite(ctx, tr, "", liteStopScriptPath, script, 0o700); err != nil {
		if ctx.Err() != nil {
			return "", "", 1, ctx.Err()
		}
		return tr.Run(ctx, stopLiteDaemonCmd())
	}
	out, stderr, code, err := tr.Run(ctx, liteStopRunCmd())
	if err != nil || code != 0 {
		return out, stderr, code, err
	}
	return tr.Run(ctx, liteStoppedCheck)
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

func flushLiteFirewallCmd() string {
	return joinShellOneLine(liteFlushFirewallBody)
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
	out, _, code, err := tr.Run(ctx, liteResidueCheckCommand())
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
	if err := takeMaintenance(ctx, write); err != nil {
		return nil, err
	}
	release := sync.OnceValue(func() error {
		return releaseMaintenance(lockTransport, func(c context.Context) (Transport, func(), error) {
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
	preDir, dirErr := remoteDirExists(ctx, write, LiteSSHDir)
	if dirErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(dirErr) {
		if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
			write = fresh
			lockTransport = fresh
			preDir, dirErr = remoteDirExists(ctx, write, LiteSSHDir)
		} else {
			write = nil
			lockTransport = nil
		}
	}
	if dirErr != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 是否已存在，已中止以保护原有密钥: %w", LiteSSHDir, dirErr)
	}
	res.PreExistingDir = preDir

	hookExists, hookErr := remoteFileExists(ctx, write, LiteHookDir+"/start.sh")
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
	existingMeta, _ := readLiteCompanionMeta(ctx, write)

	fastPathReady := false
	if res.PreExistingDir && hookExists &&
		opts.DropbearPath == "" && opts.DropbearURL == "" &&
		!opts.ReplaceAllKeys && !opts.ForceReinstall {
		probeCmd := fmt.Sprintf("test -s %s && test -x %s && grep 'sync_dev_nodes' %s >/dev/null 2>&1 && test -x %s && echo ready || echo missing",
			shellQuote(liteDropbearXZPath), shellQuote(liteSSHStartPath), shellQuote(liteSSHStartPath), shellQuote(LiteHookDir+"/start.sh"))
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
		free, dfErr = dfBytes(ctx, write, LiteRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", LiteRoot, dfErr)
		}
		if free-fastAuthPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 追加 SSH 公钥预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(fastAuthPeak), LiteRoot, humanBytes(free), humanBytes(free-fastAuthPeak), humanBytes(FlashFloorBytes))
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
		free, dfErr = dfBytes(ctx, write, LiteRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", LiteRoot, dfErr)
		}
		if free-sshPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(sshPeak), LiteRoot, humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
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
		verify, probeErr = tryLiteSSHFastPath(ctx, write, deps, probeReq, host, authorizedLine)
		if probeErr == nil && verify != nil {
			res.FastPathUsed = true
			res.DropbearSource = "existing:router"
			Emit(emit, StepUpload, TotalSteps, "已快速追加本机 SSH 公钥（Lite Beta）", liteAuthorizedKeysPath, LevelInfo, 60)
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
			free, dfErr = dfBytes(ctx, write, LiteRoot)
			if dfErr != nil {
				return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", LiteRoot, dfErr)
			}
			if free-sshPeak < FlashFloorBytes {
				return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
					ErrFlashFloor, humanBytes(sshPeak), LiteRoot, humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
			}
		}
	}

	if !fastPathReady {
		if exactPeak := liteSSHFlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1)); exactPeak > sshPeak && free-exactPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(exactPeak), LiteRoot, humanBytes(free), humanBytes(free-exactPeak), humanBytes(FlashFloorBytes))
		}
		if res.PreExistingDir {
			if _, _, code, err := write.Run(ctx, "rm -rf /tmp/zteplus-lite-ssh.prev && cp -a "+LiteSSHDir+" /tmp/zteplus-lite-ssh.prev"); err != nil || code != 0 {
				return nil, fmt.Errorf("workflow: 无法备份已存在的 %s，拒绝覆盖", LiteSSHDir)
			}
		}

		cleanupFailedDeploy := func() error {
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			rbTr, rbClose, rbConnErr := acquireRecoveryTransport(rbCtx, write, telnetBootstrapped, req, deps, backup)
			if rbConnErr != nil {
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
			if res.PreExistingDir {
				if _, _, rbCode, rbErr := rbTr.Run(rbCtx, "if [ -d /tmp/zteplus-lite-ssh.prev ]; then rm -rf "+LiteSSHDir+" && mv /tmp/zteplus-lite-ssh.prev "+LiteSSHDir+"; else exit 2; fi"); rbErr != nil || rbCode != 0 {
					return fmt.Errorf("回滚原 %s 失败（rc=%d, err=%v）", LiteSSHDir, rbCode, rbErr)
				}
				_, _, _, _ = rbTr.Run(rbCtx, "rm -f "+shellQuote(LiteRunDir+"/bin/dropbear")+" "+shellQuote(LiteRunDir+"/bin/.dropbear.md5"))
				_, _, _, _ = rbTr.Run(rbCtx, "/bin/sh "+liteSSHStartPath+" 2>/dev/null || true")
				return nil
			}
			rmCmd := stopLiteDropbearBody() + "; rm -rf " + LiteSSHDir + " " +
				shellQuote(LiteRunDir+"/bin/dropbear") + " " +
				shellQuote(LiteRunDir+"/bin/.dropbear.md5") + " " +
				shellQuote(LiteRunDir+"/bin/dropbearkey") + " " +
				shellQuote(liteDropbearPIDFile)
			if !hookExists {
				rmCmd += " " + LiteHookDir
			}
			rmCmd += "; if [ ! -e " + shellQuote(LiteBinaryXZ) + " ]; then rm -f " + shellQuote(liteMasterStartPath) + " " + shellQuote(liteMasterStopPath) + "; fi" +
				"; rmdir " + LiteBinDir + " " + LiteDir + " 2>/dev/null || true; sync"
			if _, _, rmCode, rmErr := rbTr.Run(rbCtx, rmCmd); rmErr != nil || rmCode != 0 {
				return fmt.Errorf("清理未完成的 Lite SSH 残留失败（rc=%d, err=%v）", rmCode, rmErr)
			}
			return nil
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
		Emit(emit, StepUpload, TotalSteps, fmt.Sprintf("正在部署静态 %s Dropbear SSH（Lite Beta）", archLabel), LiteSSHDir, LevelInfo, 45)
		uploadCtx := withLiteHTTPPullState(ctx)
		dropbearXZDone := false
		if err := uploadLiteSSHTreeTracked(uploadCtx, write, host, dropbearXZ, authorizedLine, opts.ReplaceAllKeys, &dropbearXZDone); err != nil {
			if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(err) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 写入超时或连接中断，等待闪存稳定后自动重连重试", safeErr(err), LevelWarn, 48)
				if sleepErr := deps.sleep(ctx, 2*time.Second); sleepErr == nil {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						write = fresh
						lockTransport = fresh
						if _, _, rc, cleanErr := write.Run(ctx, fmt.Sprintf("rm -f %s/*.tmp %s/*.b64 %s/*.tmp %s/*.tmp %s/bin/*.tmp",
							LiteSSHDir, LiteSSHDir, LiteDir, LiteHookDir, LiteHookDir)); cleanErr != nil {
							return failLiteDeploy(fmt.Errorf("重试前清理临时文件失败: %w", cleanErr))
						} else if rc != 0 {
							return failLiteDeploy(fmt.Errorf("重试前清理临时文件失败（rc=%d）", rc))
						}
						if dropbearXZDone {
							okExists, exErr := remoteFileExists(ctx, write, liteDropbearXZPath)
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
						retryFree, retryDFErr := dfBytes(ctx, write, LiteRoot)
						if retryDFErr != nil {
							err = fmt.Errorf("workflow: 重试前无法读取 %s 剩余空间: %w", LiteRoot, retryDFErr)
						} else if retryFree-retryPeak < FlashFloorBytes {
							err = fmt.Errorf("%w: 重试部署 Lite SSH 预计占用 %s，%s 剩余 %s，写入后仅剩 %s（底线 %s）",
								ErrFlashFloor, humanBytes(retryPeak), LiteRoot, humanBytes(retryFree), humanBytes(retryFree-retryPeak), humanBytes(FlashFloorBytes))
						} else {
							err = uploadLiteSSHTreeTracked(uploadCtx, write, host, dropbearXZ, authorizedLine, opts.ReplaceAllKeys, &dropbearXZDone)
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
		_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(LiteRunDir+"/bin/dropbear")+" "+shellQuote(LiteRunDir+"/bin/.dropbear.md5"))
		_, _, code, startErr := runWithMinTimeout(ctx, write, "/bin/sh "+liteSSHStartPath, liteTelnetWriteTimeout)
		if startErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(startErr) {
			Emit(emit, StepSSH, TotalSteps, "启动 Lite SSH 时 Telnet 连接中断，正在自动重连重试", safeErr(startErr), LevelWarn, 57)
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				write = fresh
				lockTransport = fresh
				_, _, code, startErr = runWithMinTimeout(ctx, write, "/bin/sh "+liteSSHStartPath, liteTelnetWriteTimeout)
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
			diagSuffix := diagnoseSSHWithCommand(ctx, write, probeErr, runtime.GOOS, emit, liteVerifyDiagCmd)
			if rbErr := cleanupFailedDeploy(); rbErr != nil {
				return nil, fmt.Errorf("%w: 新的 Lite SSH 密钥无法登录且恢复原状失败（%w）: %v%s", ErrSSHNotVerified, rbErr, probeErr, diagSuffix)
			}
			return nil, fmt.Errorf("%w: 新的 Lite SSH 密钥无法登录，已保留原状: %v%s", ErrSSHNotVerified, probeErr, diagSuffix)
		}
		if res.PreExistingDir {
			_, _, _, _ = write.Run(ctx, "rm -rf /tmp/zteplus-lite-ssh.prev")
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
		if fp, fpErr := readLiteHostKeyFingerprint(ctx, verify); fpErr == nil && fp != "" {
			res.HostKeyFingerprint = fp
		}
	}
	Emit(emit, StepVerify, TotalSteps, "SSH 登录验证通过（Lite Beta）", firstNonEmpty(res.User, "root"), LevelInfo, 70)

	// Enable QDCfg.OwdptsplugindEnable ONLY after SSH login is verified.
	qdFields := readQDCfgFields(ctx, verify)
	origOwdpts := strings.TrimSpace(qdFields["OwdptsplugindEnable"])
	origUU := strings.TrimSpace(qdFields["QdUUplugindEnable"])
	if origOwdpts != "0" && origOwdpts != "1" {
		return nil, errors.New("无法读取 OwdptsplugindEnable 原值，未关闭 Telnet")
	}
	// Keep the original value across retries even if save or readback fails.
	if existingMeta == nil {
		existingMeta = &liteCompanionMeta{SchemaVersion: 1, CreatedAt: timestamp(), PreExistingSSH: res.PreExistingDir}
	}
	if existingMeta.OriginalOwdptsEnable == "" || existingMeta.OriginalUUEnable == "" {
		existingMeta.OriginalOwdptsEnable = firstNonEmpty(existingMeta.OriginalOwdptsEnable, origOwdpts)
		existingMeta.OriginalUUEnable = firstNonEmpty(existingMeta.OriginalUUEnable, origUU)
		if err := writeLiteCompanionMeta(ctx, verify, host, *existingMeta); err != nil {
			return nil, fmt.Errorf("保存 Lite 自启原值失败，未关闭 Telnet: %w", err)
		}
	}
	if err := setLiteAutostart(ctx, verify, "1"); err != nil {
		return nil, fmt.Errorf("Lite 自启未确认，未关闭 Telnet: %w", err)
	}
	Emit(emit, StepPlugin, TotalSteps, "已验证 owdpts 自启挂钩", LiteHookDir, LevelInfo, 78)

	// Lock the 4 silent-upgrade switches over verified SSH.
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

	if len(existingMeta.OriginalSwitches) == 0 {
		existingMeta.OriginalSwitches = cloneStringMap(localOrigSwitches)
		if len(existingMeta.OriginalSwitches) == 0 {
			existingMeta.OriginalSwitches = cloneStringMap(res.OriginalSwitches)
		}
		if len(existingMeta.OriginalSwitches) > 0 {
			if err := writeLiteCompanionMeta(ctx, verify, host, *existingMeta); err != nil {
				return nil, fmt.Errorf("保存 Lite 升级开关原值失败，未关闭 Telnet: %w", err)
			}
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
	existing, existed, err := readRemoteAuthorizedKeysFailClosed(ctx, write, liteAuthorizedKeysPath)
	if err != nil {
		return nil, err
	}
	merged := mergeAuthorizedKeys(existing, authorizedLine)
	if err := uploadFileLite(ctx, write, host, liteAuthorizedKeysPath, merged, 0o600); err != nil {
		return nil, fmt.Errorf("workflow: 写入 %s 失败: %w", liteAuthorizedKeysPath, err)
	}
	failWithRollback := func(origErr error) (Transport, error) {
		if rbErr := restoreAuthorizedKeysWithDetachedCtx(ctx, write, host, liteAuthorizedKeysPath, existing, existed, true); rbErr != nil {
			return nil, errors.Join(origErr, rbErr)
		}
		return nil, origErr
	}
	chmodCmd := fmt.Sprintf("chmod 0700 %s && chmod 0600 %s", LiteSSHDir, liteAuthorizedKeysPath)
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
	if _, _, code, startErr := write.Run(ctx, "/bin/sh "+liteSSHStartPath); startErr != nil || code != 0 {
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
	return uploadLiteSSHTreeTracked(ctx, tr, host, dropbearXZ, authorizedLine, replaceAllKeys, &done)
}

func uploadLiteSSHTreeTracked(ctx context.Context, tr Transport, host string, dropbearXZ []byte, authorizedLine string, replaceAllKeys bool, dropbearXZDone *bool) error {
	ctx = withLiteHTTPPullState(ctx)
	for _, dir := range []string{LiteDir, LiteSSHDir, LiteBinDir, LiteHookDir, LiteHookDir + "/bin"} {
		if _, _, code, err := runWithMinTimeout(ctx, tr, "mkdir -p "+dir, liteTelnetWriteTimeout); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("workflow: 无法创建 %s（rc=%d）", dir, code)
		}
	}
	if dropbearXZDone == nil || !*dropbearXZDone {
		if err := uploadFileLite(ctx, tr, host, liteDropbearXZPath, dropbearXZ, 0o644); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", liteDropbearXZPath, err)
		}
		if dropbearXZDone != nil {
			*dropbearXZDone = true
		}
	}
	var authData []byte
	if replaceAllKeys {
		authData = []byte(strings.TrimSpace(authorizedLine) + "\n")
	} else {
		existing, _, readErr := readRemoteAuthorizedKeysFailClosed(ctx, tr, liteAuthorizedKeysPath)
		if readErr != nil {
			return readErr
		}
		authData = mergeAuthorizedKeys(existing, authorizedLine)
	}
	if err := uploadFileLite(ctx, tr, host, liteAuthorizedKeysPath, authData, 0o600); err != nil {
		return fmt.Errorf("workflow: 写入 %s 失败: %w", liteAuthorizedKeysPath, err)
	}
	files := []struct {
		path string
		data []byte
		perm uint32
	}{
		{liteSSHStartPath, []byte(liteSSHStartScript), 0o755},
		{liteSSHStopPath, []byte(liteSSHStopScript), 0o755},
		{liteMasterStartPath, []byte(liteMasterStartScript), 0o755},
		{liteMasterStopPath, []byte(liteMasterStopScript), 0o755},
		{LiteHookDir + "/bin/.version", []byte(liteHookVersionContent), 0o644},
		{LiteHookDir + "/start.sh", []byte(liteHookStartScript), 0o755},
		{LiteHookDir + "/stop.sh", []byte(liteHookStopScript), 0o755},
	}
	for _, f := range files {
		if err := uploadFileLite(ctx, tr, host, f.path, f.data, f.perm); err != nil {
			return fmt.Errorf("workflow: 上传 %s 失败: %w", f.path, err)
		}
	}
	if _, _, code, err := runWithMinTimeout(ctx, tr, fmt.Sprintf(
		"chmod 0700 %s && chmod 0600 %s && chmod 0755 %s %s %s %s %s %s && sync",
		LiteSSHDir, liteAuthorizedKeysPath,
		liteSSHStartPath, liteSSHStopPath,
		liteMasterStartPath, liteMasterStopPath,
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

	cfgState, cfgErr := probeRemoteFileState(ctx, tr, LiteConfigPath)
	if cfgErr != nil && configMode != "reset" {
		return nil, fmt.Errorf("workflow: 无法确认现有 Lite 配置状态，已中止以防误覆盖: %w", cfgErr)
	}
	if configMode != "reset" && cfgState != "exists" {
		if cfgState != "absent" {
			return nil, errors.New("Lite 配置为空，请先用工具箱修复")
		}
		for _, path := range []string{LiteBinaryXZ, LiteRecordPath, LiteDir + "/rpkg-v1/slot.json", litePendingPath} {
			if state, e := probeRemoteFileState(ctx, tr, path); e != nil || state != "absent" {
				return nil, errors.New("现有 Lite 配置丢失，请先修复或明确选择重置配置")
			}
		}
	}
	if configMode == "preserve" && cfgState != "exists" {
		return nil, fmt.Errorf("workflow: 未检测到现有 ZTEPlus-Lite 配置，无法按保留配置模式修复")
	}
	adsState, adsErr := probeRemoteFileState(ctx, tr, LiteAdsGZPath)
	if adsErr != nil && configMode != "reset" {
		return nil, fmt.Errorf("workflow: 无法确认现有 Lite 广告规则状态，已中止以防误覆盖: %w", adsErr)
	}
	pf.hasExistingConfig = cfgState == "exists"
	pf.preserveAds = configMode != "reset" && (adsState == "exists" || adsState == "empty")
	pf.preserveConfig = pf.hasExistingConfig && configMode != "reset"

	free, err := dfBytes(ctx, tr, LiteRoot)
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", LiteRoot, err)
	}
	// No credit for the previous file's logical size, including on JFFS2.
	caPeak := int64(len(staged.caGZ)) * 2
	if caState, caErr := probeRemoteFileState(ctx, tr, LiteCAGZPath); caErr == nil {
		switch caState {
		case "absent":
			caPeak = int64(len(staged.caGZ))
		case "exists":
			if verifyRemoteMD5(ctx, tr, LiteCAGZPath, liteMD5Hex(staged.caGZ)) == nil {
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
		if pf.hasExistingConfig {
			return nil, fmt.Errorf("%w: 空间不足以安全保留旧版，请先在本地保存设置和恢复包，再分步重装", ErrFlashFloor)
		}
		if reservedBytes > 0 {
			return nil, fmt.Errorf("%w: %s 剩余 %s，扣除 Lite SSH（%s）与 ZTEPlus-Lite 峰值占用（%s）后仅剩 %s（底线 %s）",
				ErrFlashFloor, LiteRoot, humanBytes(free), humanBytes(reservedBytes), humanBytes(pf.actualPeak),
				humanBytes(effectiveFree-pf.actualPeak), humanBytes(FlashFloorBytes))
		}
		return nil, fmt.Errorf("%w: %s 剩余 %s，ZTEPlus-Lite 峰值占用 %s，安装后仅剩 %s（底线 %s）",
			ErrFlashFloor, LiteRoot, humanBytes(free), humanBytes(pf.actualPeak),
			humanBytes(effectiveFree-pf.actualPeak), humanBytes(FlashFloorBytes))
	}
	Emit(emit, StepPreflight, TotalSteps, "/status 闪存预算通过",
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
	release, lockErr := acquireMaintenance(ctx, tr)
	if lockErr != nil {
		return nil, lockErr
	}
	defer release()
	if err := checkLitePending(ctx, tr); err != nil {
		return nil, err
	}
	if res.SSHHostKeyFingerprint == "" {
		if hk, ok := tr.(interface{ HostKeyFingerprint() string }); ok {
			res.SSHHostKeyFingerprint = strings.TrimSpace(hk.HostKeyFingerprint())
		}
	}

	if priorMeta, metaErr := readLiteCompanionMeta(ctx, tr); metaErr == nil && priorMeta != nil {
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
		free, dfErr := dfBytes(ctx, tr, LiteRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 %s 剩余空间: %w", LiteRoot, dfErr)
		}

		pf.freeBefore = free
		if free-pf.actualPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: %s 剩余 %s，ZTEPlus-Lite 峰值占用 %s，安装后仅剩 %s（底线 %s）",
				ErrFlashFloor, LiteRoot, humanBytes(free), humanBytes(pf.actualPeak),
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
		if len(originalSwitches) == 0 {
			originalSwitches, err = saveLocalUpgradeSwitchesOriginalForIdentity(req.WorkDirOrDefault(), host, res.SSHHostKeyFingerprint, profile.ID, pf.firmware, before)
			if err != nil {
				return nil, fmt.Errorf("保存升级开关原值失败: %w", err)
			}
		}
		mergeOriginalSwitchesIntoLiteMeta(ctx, tr, host, originalSwitches)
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
	prior, err := probeRemoteFileState(ctx, tr, LiteBinaryXZ)
	if err != nil {
		return nil, err
	}
	direct, err := probeRemoteFileState(ctx, tr, LiteConfigPath+".direct")
	if err != nil {
		return nil, err
	}
	caChanged := verifyRemoteMD5(ctx, tr, LiteCAGZPath, liteMD5Hex(staged.caGZ)) != nil
	Emit(emit, StepUpload, TotalSteps, "停止旧版 ZTEPlus-Lite（如正在运行）", "", LevelInfo, 50)
	if err := liteRunChecked(ctx, tr, stopLiteDaemonCmd(), "停止"); err != nil {
		return nil, err
	}
	cleanupRAM := fmt.Sprintf("rm -f %s %s %s %s", shellQuote(LiteRunDir+"/bin/zteplus-lite"), shellQuote(LiteRunDir+"/.zteplus-lite.md5"), shellQuote(LiteRunDir+"/ca-certificates.crt"), shellQuote(LiteRunDir+"/.ca.md5"))
	if err := liteRunChecked(ctx, tr, cleanupRAM, "清理运行副本"); err != nil {
		return nil, err
	}
	if err := prepareLiteUpgrade(ctx, tr, pf, caChanged, configMode == "reset"); err != nil {
		return nil, err
	}
	commitStarted := false
	defer func() {
		if commitStarted {
			return
		}
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 25*time.Second)
		defer cancel()
		if err := liteRestorePending(rbCtx, tr); err != nil {
			retErr = errors.Join(retErr, err)
			return
		}
		if prior == "exists" && direct == "absent" && pf.hasExistingConfig {
			if err := liteRunChecked(rbCtx, tr, cleanupRAM+" && /bin/sh "+liteBinStartPath, "启动原版本"); err != nil {
				retErr = errors.Join(retErr, err)
			}
		}
	}()
	if direct != "absent" || configMode == "reset" {
		if err := liteCheckedUpload(ctx, tr, LiteConfigPath+".plugins-disabled", []byte("1"), 0600); err != nil {
			return nil, err
		}
		if err := liteRunChecked(ctx, tr, "sync && test -s "+LiteConfigPath+".plugins-disabled", "保存插件禁启"); err != nil {
			return nil, err
		}
	}
	if err := stageAndInstallLiteBinary(ctx, tr, staged.daemonXZ); err != nil {
		return nil, err
	}
	if err := verifyRemoteLiteELF(ctx, tr, profile, LiteBinaryXZ); err != nil {
		return nil, err
	}
	res.Uploaded = append(res.Uploaded, LiteBinaryXZ)

	md5Line := []byte(fmt.Sprintf("%s  zteplus-lite.xz\n", liteMD5Hex(staged.daemonXZ)))
	type uploadItem struct {
		path string
		data []byte
		perm uint32
	}
	uploads := []uploadItem{
		{liteBinMD5Path, md5Line, 0o644},
	}
	if caChanged {
		uploads = append(uploads, uploadItem{LiteCAGZPath, staged.caGZ, 0o644})
	} else {
		Emit(emit, StepUpload, TotalSteps, "CA 证书未变化，跳过重复写入闪存", LiteCAGZPath, LevelInfo, 62)
	}
	if !pf.preserveConfig {
		cfgJSON, cfgErr := buildLiteConfigJSON()
		if cfgErr != nil {
			return nil, cfgErr
		}
		uploads = append(uploads, uploadItem{LiteConfigPath, cfgJSON, 0o600})

	}
	if !pf.preserveAds {
		uploads = append(uploads, uploadItem{LiteAdsGZPath, staged.adsGZ, 0o644})
	}
	uploads = append(uploads,
		uploadItem{liteBinStartPath, []byte(liteBinStartScriptFor(profile)), 0o755},
		uploadItem{liteBinStopPath, []byte(liteBinStopScript), 0o755},

		uploadItem{liteMasterStopPath, []byte(liteMasterStopScript), 0o755},
	)

	for _, u := range uploads {
		if err := liteCheckedUpload(ctx, tr, u.path, u.data, u.perm); err != nil {
			return nil, fmt.Errorf("workflow: 上传 %s 失败: %w", u.path, err)
		}
		res.Uploaded = append(res.Uploaded, u.path)
	}
	if err := liteRunChecked(ctx, tr, "sync", "保存安装文件"); err != nil {
		return nil, err
	}
	Emit(emit, StepUpload, TotalSteps, "已上传 ZTEPlus-Lite（Beta）", fmt.Sprintf("%d 个文件", len(res.Uploaded)), LevelInfo, 70)

	if _, _, code, err := tr.Run(ctx, "/bin/sh "+liteBinStartPath+" --check-candidate"); err != nil {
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
			return nil, fmt.Errorf("workflow: ZTEPlus-Lite 健康检查失败（%s），请查看 %s", safeErr(lastHTTPErr), liteDaemonLogFile)
		}
		return nil, fmt.Errorf("workflow: ZTEPlus-Lite 未在 30 秒内就绪，请查看 %s", liteDaemonLogFile)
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
		CreatedPaths:          []string{LiteDir, LiteHookDir},
		ConfigPreserved:       res.ConfigPreserved,
		OriginalSwitches:      cloneStringMap(res.OriginalSwitches),
		PreExistingSSH:        preExistingSSH,
		PreExistingSSHDir:     preExistingSSH,
	}
	recData, mErr := json.MarshalIndent(rec, "", "  ")
	if mErr != nil {
		return nil, mErr
	}
	if err := liteCheckedUpload(ctx, tr, LiteRecordPath, append(recData, '\n'), 0600); err != nil {
		return nil, err
	}

	after, dfErr := dfBytes(ctx, tr, LiteRoot)
	if dfErr != nil {
		return nil, fmt.Errorf("workflow: 安装后无法读取 %s 剩余空间，已中止提交并回滚: %w", LiteRoot, dfErr)
	}
	if after < FlashFloorBytes {
		return nil, fmt.Errorf("%w: 安装后 %s 实测剩余空间 %s 低于 %s 安全底线，已中止提交并回滚",
			ErrFlashFloor, LiteRoot, humanBytes(after), humanBytes(FlashFloorBytes))
	}

	// An ambiguous acknowledgment is not permission to replay or undo.
	commitStarted = true
	if direct != "absent" {
		if err := liteRunChecked(ctx, tr, liteRetireDirectCmd, "恢复管理"); err != nil {
			return nil, err
		}
	}
	if err := liteRunChecked(ctx, tr, liteCommitCmd, "确认新版"); err != nil {
		return nil, err
	}
	if err := liteRunChecked(ctx, tr, "rm -rf "+LiteDir+"/.previous && sync", "清理旧版"); err != nil {
		res.Warnings = append(res.Warnings, err.Error())
	}
	if free, err := dfBytes(ctx, tr, LiteRoot); err == nil {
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
	res := &RestoreResult{Tier: opts.Tier, SSHKept: true}
	if opts.RestoreConfigBin != (upload != nil) {
		return res, true, errors.New("Lite 配置恢复缺少上传步骤，已中止")
	}
	release, lockErr := acquireMaintenance(ctx, tr)
	if lockErr != nil {
		return res, true, lockErr
	}
	release = sync.OnceFunc(release)
	defer release()
	run := func(label, cmd string) error {
		if _, errOut, code, err := tr.Run(ctx, cmd); err != nil {
			return err
		} else if code != 0 {
			return fmt.Errorf("%s 失败（rc=%d）：%s", label, code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Executed = append(res.Executed, label)
		return nil
	}

	remoteRec, _ := readLiteInstallRecord(ctx, tr)
	liteMeta, _ := readLiteCompanionMeta(ctx, tr)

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
	if _, errOut, code, err := runLiteStopDaemon(ctx, tr); err != nil || code != 0 {
		if err == nil {
			err = fmt.Errorf("停止 zteplus-lite 失败（rc=%d）：%s", code, truncate(strings.TrimSpace(errOut), 160))
		}
		res.Partial = true
		res.Warnings = append(res.Warnings, "停止 zteplus-lite 未确认完成："+safeErr(err))
		Emit(emit, StepVerify, TotalSteps, "停止 zteplus-lite 出现告警", safeErr(err), LevelWarn, 30)
		return res, true, errors.New("无法确认 Lite 已停止，未删除任何配置或插件，已保留 SSH")
	}
	res.Executed = append(res.Executed, "停止 zteplus-lite")
	if err := run("清理 ZTEPLUS DNS 防火墙链", flushLiteFirewallCmd()); err != nil {
		res.Partial = true
		res.Warnings = append(res.Warnings, "清理 ZTEPLUS 防火墙链未确认完成："+safeErr(err))
		Emit(emit, StepVerify, TotalSteps, "清理防火墙链出现告警", safeErr(err), LevelWarn, 35)
	}
	stdRemove := fmt.Sprintf(
		"rm -rf %s %s %s %s %s %s/proxy-nodes.json %s/.config.tmp.* %s/.proxy-nodes.tmp.* "+
			"%s/proxy-domains.txt %s/ads-live.txt %s/lite.log* %s/.feed.* %s/.proxy-feed.* %s/.ads-live.tmp.* %s/.proxy-domains.tmp.* "+
			"%s/bin/zteplus-lite %s/.zteplus-lite.md5 %s/ca-certificates.crt %s/.ca.md5 "+
			"%s %s %s /var/log/zteplus-lite.log* "+
			LiteDir+"/.previous "+LiteDir+"/rpkg-v1 "+LiteRunDir+"/rpkg-v1 "+LiteRunDir+"/.ctl "+LiteRunDir+"/prev "+LiteRunDir+"/stage "+
			LiteConfigPath+".plugins-disabled "+LiteConfigPath+".direct "+litePendingPath+" "+
			LiteConfigPath+".plugins-disabled.tmp "+LiteConfigPath+".tmp "+LiteRecordPath+".tmp "+LiteCAGZPath+".tmp "+LiteAdsGZPath+".tmp "+
			litePendingPath+".tmp "+liteMasterStartPath+".tmp "+liteMasterStopPath+".tmp && sync",
		LiteBinDir, LiteConfigPath, LiteAdsGZPath, LiteCAGZPath, LiteRecordPath, LiteDir, LiteDir, LiteDir,
		LiteRunDir, LiteRunDir, LiteRunDir, LiteRunDir, LiteRunDir, LiteRunDir, LiteRunDir,
		LiteRunDir, LiteRunDir, LiteRunDir, LiteRunDir,
		liteSupScriptPath, liteSupPIDFile, liteDaemonPIDFile)
	if rmErr := run("移除 ZTEPlus-Lite 运行文件", stdRemove); rmErr != nil {
		res.Partial = true
		res.Warnings = append(res.Warnings, "移除 ZTEPlus-Lite 文件失败，已保留 SSH："+safeErr(rmErr))
		return res, false, fmt.Errorf("workflow: %w", rmErr)
	}
	if err := run("核对 Lite 插件和禁启记录", "for p in "+LiteDir+"/.previous "+LiteDir+"/rpkg-v1 "+LiteRunDir+"/rpkg-v1 "+LiteConfigPath+".plugins-disabled "+litePendingPath+" "+LiteConfigPath+".direct "+LiteBinDir+"; do [ ! -e \"$p\" ] && [ ! -L \"$p\" ] || exit 1; done"); err != nil {
		res.Partial = true
		return res, true, errors.New("Lite 插件残留检查未通过，已保留 SSH")
	}
	Emit(emit, StepPlugin, TotalSteps, "已卸载 ZTEPlus-Lite（SSH 保留）", LiteDir, LevelInfo, 55)

	// Fail-closed residue gate BEFORE completing RestoreStandard or deleting SSH / closing Telnet in RestoreFull.
	residue, residueErr := checkLiteResidue(ctx, tr)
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
	if upload != nil {
		// Upload while the maintenance lock, SSH tree and DB startup flag are intact.
		if err := upload(); err != nil {
			res.Partial = true
			out, _, code, probeErr := tr.Run(ctx, "test -f "+liteDropbearXZPath+" && echo yes || echo no")
			res.SSHKept = !telnetBootstrapped && probeErr == nil && code == 0 && strings.TrimSpace(out) == "yes"
			return res, false, err
		}
		res.Executed = append(res.Executed, "上传并导入纯净原厂 config.bin")
	} else {
		// Restore original 4 silent-upgrade switches + UU toggle (if paused).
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
		if liteMeta != nil && liteMeta.OriginalUUEnable == "1" {
			if qd := readQDCfgFields(ctx, tr); qd["QdUUplugindEnable"] == "0" {
				if _, _, code, err := tr.Run(ctx, "sendcmd 1 DB set QDCfg 0 QdUUplugindEnable 1 && sendcmd 1 DB save && sync"); err == nil && code == 0 {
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
		paths := LiteDir + " " + LiteRunDir + " /var/log/zteplus-lite.log* /var/log/zteplus-lite-ssh.log*"
		if ownedHook {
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

// collectLiteSSHFacts augments InspectResult with Lite-specific facts from /status
// and QDCfg after Inspect identifies a LitePlatform router over SSH.
func collectLiteSSHFacts(ctx context.Context, tr Transport, res *InspectResult) {
	// Replace generic /Plugin free-space fact with authoritative /status reading.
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
	if free, err := dfBytes(ctx, tr, LiteRoot); err == nil {
		res.PluginFree = free
		addFact("/status 剩余", humanBytes(free), free >= FlashFloorBytes, "Lite Beta 闪存分区")
	} else {
		addFact("/status 剩余", "读取失败", false, safeErr(err))
	}
	if out, _, code, err := tr.Run(ctx, "test -f "+shellQuote(LiteBinaryXZ)+" && echo yes || echo no"); err == nil && code == 0 {
		res.ZTEPlus.Installed = strings.TrimSpace(out) == "yes"
	}
	if res.ZTEPlus.Installed {
		if rec, recErr := readLiteInstallRecord(ctx, tr); recErr == nil && rec != nil {
			res.ZTEPlus.Version = strings.TrimSpace(rec.Version)
		}
	}
	if qd := readQDCfgFields(ctx, tr); len(qd) > 0 {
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
