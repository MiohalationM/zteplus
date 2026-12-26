package workflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"zteplus-companion/core/sshclient"
	"zteplus-companion/core/ztecfg"
)

// QDCfg / uuplugind autostart layout for ZXSLC SR7011 (BE3600 Pro).
//
// ARM disassembly of stock uuplugind shows that /Plugin/uu.conf containing
// "version=v99.0.0" skips the OTA wipe of /Plugin/uu*, and setting
// QDCfg.QdUUplugindEnable=1 invokes /Plugin/uuplugin on every boot.
const (
	QDUUPluginPath          = PluginRoot + "/uuplugin"
	QDUUConfPath            = PluginRoot + "/uu.conf"
	QDUUStockBackupPath     = PluginRoot + "/uuplugin.zteplus-stock"
	QDUUConfStockBackupPath = PluginRoot + "/uu.conf.zteplus-stock"
	QDUUConfContent         = "version=v99.0.0\n"
	QDUUHookMarker          = "# ZTEPLUS_QDUU_HOOK"
	QDUUHookVersion         = "# ZTEPLUS_QDUU_HOOK_V1"
	QDUUHookChainVersion    = "# ZTEPLUS_QDUU_HOOK_V2"
	QDUUTable               = "QDCfg"
	QDUUEnableField         = "QdUUplugindEnable"
	QDUUStageDir            = "/var/run/zteplus/stage"
	QDUUSSHPrevDir          = "/var/run/zteplus-ssh32.prev"
	QDUUZteplusELF          = BinDir + "/zteplus"
	QDUUZteplusMD5          = QDUUZteplusELF + ".md5"
	QDUUZteplusSHA          = QDUUZteplusELF + ".sha256"
)

// ErrStockUUConflict marks fail-closed refusals caused by a pre-existing
// stock/third-party /Plugin/uuplugin or /Plugin/uu.conf when chain-load
// coexistence is not enabled.
var ErrStockUUConflict = errors.New("workflow: 原厂 UU 加速器冲突")

type stockUUConflictError struct {
	msg            string
	telnetLeftOpen bool
}

func (e *stockUUConflictError) Error() string { return e.msg }
func (e *stockUUConflictError) Unwrap() error { return ErrStockUUConflict }

// IsStockUUConflictTelnetLeftOpen reports whether a stock UU conflict occurred
// after newly enabling temporary Telnet and closing that Telnet could not be
// confirmed. Callers must preserve recovery/reconnect state when true.
func IsStockUUConflictTelnetLeftOpen(err error) bool {
	var ce *stockUUConflictError
	return errors.As(err, &ce) && ce.telnetLeftOpen
}

func wrapStockUUConflictTelnetLeftOpen(baseErr error, detail string) error {
	msg := baseErr.Error()
	if strings.TrimSpace(detail) != "" {
		msg += "（警告：" + strings.TrimSpace(detail) + "）"
	}
	return &stockUUConflictError{
		msg:            msg,
		telnetLeftOpen: true,
	}
}

func closeNewlyOpenedTelnetOnStockUUConflict(
	ctx context.Context,
	tr Transport,
	deps Deps,
	host string,
	profile ztecfg.DeviceProfile,
	conflictErr error,
	emit ProgressFunc,
) error {
	Emit(emit, StepTelnet, TotalSteps, "检测到原厂 UU 冲突，正在关闭刚开启的临时 Telnet", "", LevelWarn, 28)
	closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	if _, err := disableTelnetOverTelnetProfile(closeCtx, tr, profile, emit); err != nil {
		return wrapStockUUConflictTelnetLeftOpen(conflictErr, "自动关闭刚开启的临时 Telnet 失败，请核对设备 Telnet 状态："+safeErr(err))
	}
	_ = tr.Close()
	_ = deps.sleep(closeCtx, 1500*time.Millisecond)
	if !verifyTelnetPort(closeCtx, host, false, deps) {
		return wrapStockUUConflictTelnetLeftOpen(conflictErr, fmt.Sprintf("已写入关闭配置但未确认临时 Telnet 端口（:%d）关闭，请核对设备状态", TelnetPort))
	}
	Emit(emit, StepTelnet, TotalSteps, "已关闭刚开启的临时 Telnet", fmt.Sprintf(":%d", TelnetPort), LevelInfo, 30)
	return conflictErr
}

func foreignUUBinaryErr() error {
	return &stockUUConflictError{
		msg: fmt.Sprintf("workflow: 检测到非 ZTEPlus 的原厂 UU 加速器二进制（%s），拒绝覆盖；请先在路由器原厂后台关闭/卸载网易 UU 加速器，或勾选「与原厂 UU 加速器链式共存（Beta）」后再试", QDUUPluginPath),
	}
}

func foreignUUConfErr() error {
	return &stockUUConflictError{
		msg: fmt.Sprintf("workflow: 无法确认 %s 归属（可能属于原厂 UU 加速器），拒绝覆盖或删除；请先在路由器原厂后台关闭/卸载网易 UU 加速器，或勾选「与原厂 UU 加速器链式共存（Beta）」后再试", QDUUConfPath),
	}
}

const qduuHookScript = `#!/bin/sh
# ZTEPLUS_QDUU_HOOK_V1
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

if [ -x /Plugin/ssh32/start.sh ]; then
    /bin/sh /Plugin/ssh32/start.sh
fi

zteplus_init_running() {
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
        [ -r "$p/cmdline" ] || continue
        arg0=$(tr '\000' '\n' < "$p/cmdline" 2>/dev/null | sed -n 1p)
        arg1=$(tr '\000' '\n' < "$p/cmdline" 2>/dev/null | sed -n 2p)
        case "$arg0" in
            /Plugin/zteplus/bin/zteplus|/var/run/zteplus/bin/zteplus) return 0 ;;
        esac
        case "$arg1" in
            /Plugin/apps/zteplus/init.sh) return 0 ;;
        esac
    done
    return 1
}

if [ -x /Plugin/apps/zteplus/start.sh ] && ! zteplus_init_running; then
    (/bin/sh /Plugin/apps/zteplus/start.sh </dev/null >/dev/null 2>&1 &)
fi

exit 0
`

const qduuChainHookScript = `#!/bin/sh
# ZTEPLUS_QDUU_HOOK_V2
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

if [ -x /Plugin/ssh32/start.sh ]; then
    /bin/sh /Plugin/ssh32/start.sh
fi

zteplus_init_running() {
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
        [ -r "$p/cmdline" ] || continue
        arg0=$(tr '\000' '\n' < "$p/cmdline" 2>/dev/null | sed -n 1p)
        arg1=$(tr '\000' '\n' < "$p/cmdline" 2>/dev/null | sed -n 2p)
        case "$arg0" in
            /Plugin/zteplus/bin/zteplus|/var/run/zteplus/bin/zteplus) return 0 ;;
        esac
        case "$arg1" in
            /Plugin/apps/zteplus/init.sh) return 0 ;;
        esac
    done
    return 1
}

if [ -x /Plugin/apps/zteplus/start.sh ] && ! zteplus_init_running; then
    (/bin/sh /Plugin/apps/zteplus/start.sh </dev/null >/dev/null 2>&1 &)
fi

if [ -x /Plugin/uuplugin.zteplus-stock ]; then
    (/Plugin/uuplugin.zteplus-stock "$@" </dev/null >/dev/null 2>&1 &)
fi

exit 0
`

// ssh32StartScriptARM64 launches the static aarch64-linux-musl Dropbear binary
// directly without /lib/ld-linux.so.3 and uses only BusyBox v1.17.2 applets.
const ssh32StartScriptARM64 = `#!/bin/sh
# ZTE SR7011 (BE3600 Pro) static ARM64 Dropbear SSH bootstrap.
# Idempotent; BusyBox v1.17.2 safe. Logs to /var/log/ssh-boot.log.
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
PIDFILE=/var/run/dropbear.pid

[ -d /var/log ] || mkdir -p /var/log
[ -x "$BASE/dropbear" ] || { echo "dropbear: missing" >>"$LOG" 2>&1; exit 1; }

is_dropbear_pid() {
    p="$1"
    case "$p" in ''|*[!0-9]*) return 1 ;; esac
    [ "$p" = "$$" ] || [ "$p" = "$PPID" ] && return 1
    [ -r "/proc/$p/cmdline" ] || return 1
    arg0=$(tr '\000' '\n' < "/proc/$p/cmdline" 2>/dev/null | sed -n 1p)
    case "$arg0" in
        "$BASE/dropbear"|*/dropbear|dropbear) return 0 ;;
    esac
    return 1
}

running() {
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        is_dropbear_pid "$pid" && return 0
    fi
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        is_dropbear_pid "$pid" && return 0
    done
    return 1
}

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
    echo "[$(date)] ssh-boot-arm64: begin"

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
        echo "devpts: entries=$(ls /dev/pts 2>/dev/null | wc -l)"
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

    chmod 700 "$BASE" "$BASE/dbd" 2>/dev/null
    chmod 600 "$BASE/dbd/authorized_keys" 2>/dev/null
    if [ ! -s "$BASE/host_ed25519" ]; then
        [ -e "$BASE/dropbearkey" ] || ln -sf dropbear "$BASE/dropbearkey"
        "$BASE/dropbearkey" -t ed25519 -f "$BASE/host_ed25519" >>"$LOG" 2>&1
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
        (HOME=/root "$BASE/dropbear" -r "$BASE/host_ed25519" \
            -D "$BASE/dbd" \
            -p "$LANIP:22" -p 127.0.0.1:22 -s -P "$PIDFILE" \
            </dev/null >>"$LOG" 2>&1 &)
        echo "dropbear: start requested on $LANIP:22"
    fi
} >>"$LOG" 2>&1
exit 0
`

// ssh32StopScriptARM64 stops the static ARM64 Dropbear binary using only
// BusyBox v1.17.2 applets (no pgrep/pkill/setsid/tail).
const ssh32StopScriptARM64 = `#!/bin/sh
# Stop the static ARM64 dropbear service started by start.sh.
export PATH=/sbin:/bin:/usr/sbin:/usr/bin

BASE=/Plugin/ssh32
PIDFILE=/var/run/dropbear.pid

signal_dropbear() {
    sig="$1"
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        case "$pid" in
            ''|*[!0-9]*) ;;
            *) [ "$pid" != "$$" ] && [ "$pid" != "$PPID" ] && kill "$sig" "$pid" 2>/dev/null || true ;;
        esac
    fi
    for p in /proc/[0-9]*; do
        pid=${p#/proc/}
        [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue
        [ -r "$p/cmdline" ] || continue
        arg0=$(tr '\000' '\n' < "$p/cmdline" 2>/dev/null | sed -n 1p)
        case "$arg0" in
            "$BASE/dropbear"|*/dropbear|dropbear) kill "$sig" "$pid" 2>/dev/null || true ;;
        esac
    done
}

signal_dropbear -TERM
sleep 1
signal_dropbear -KILL
rm -f "$PIDFILE"
echo "dropbear stopped"

if [ "$1" = "--restore-dev" ]; then
    umount /dev/pts 2>/dev/null && echo "devpts unmounted"
    umount /dev 2>/dev/null && echo "devtmpfs unmounted (a reboot also restores the factory /dev)"
fi
exit 0
`

func startWrapperForProfile(profile ztecfg.DeviceProfile) []byte {
	if !profile.UsesQDUUAutostart() {
		return startWrapper("zteplus")
	}
	return []byte("#!/bin/sh\n" +
		"# QDCfg/uuplugind autostart wrapper for /Plugin/apps/zteplus\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"[ -d /var/log ] || mkdir -p /var/log\n" +
		"echo \"[$(date)] zteplus-wrapper: invoked pid=$$ ppid=$PPID\" >> /var/log/zteplus-boot.log\n" +
		"exec /bin/sh \"$APP_DIR/init.sh\"\n")
}

func stopWrapperForProfile(profile ztecfg.DeviceProfile) []byte {
	if !profile.UsesQDUUAutostart() {
		return stopWrapper("zteplus")
	}
	return []byte("#!/bin/sh\n" +
		"# QDCfg/uuplugind stop wrapper for /Plugin/apps/zteplus (BusyBox v1.17.2 safe)\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"if [ -x \"$APP_DIR/zteplus-watchdog-cleanup.sh\" ]; then\n" +
		"  /bin/sh \"$APP_DIR/zteplus-watchdog-cleanup.sh\"\n" +
		"fi\n" +
		"signal_zteplus() {\n" +
		"  sig=\"$1\"\n" +
		"  for p in /proc/[0-9]*; do\n" +
		"    pid=${p#/proc/}\n" +
		"    [ \"$pid\" = \"$$\" ] || [ \"$pid\" = \"$PPID\" ] && continue\n" +
		"    [ -r \"$p/cmdline\" ] || continue\n" +
		"    arg0=$(tr '\\000' '\\n' < \"$p/cmdline\" 2>/dev/null | sed -n 1p)\n" +
		"    arg1=$(tr '\\000' '\\n' < \"$p/cmdline\" 2>/dev/null | sed -n 2p)\n" +
		"    case \"$arg0\" in\n" +
		"      /Plugin/zteplus/bin/zteplus|/var/run/zteplus/bin/zteplus)\n" +
		"        kill \"$sig\" \"$pid\" 2>/dev/null || true ;;\n" +
		"    esac\n" +
		"    case \"$arg1\" in\n" +
		"      /Plugin/apps/zteplus/init.sh)\n" +
		"        kill \"$sig\" \"$pid\" 2>/dev/null || true ;;\n" +
		"    esac\n" +
		"  done\n" +
		"}\n" +
		"signal_zteplus -TERM\n" +
		"sleep 1\n" +
		"signal_zteplus -KILL\n" +
		"exit 0\n")
}

// stopZTEPlusProcessCmd returns a command that terminates init.sh and zteplus
// processes using /proc cmdline scanning on QDUU (BusyBox v1.17.2) profiles, and
// preserves the exact ROM BusyBox pkill command on BE5100.
func stopZTEPlusProcessCmd(profile ztecfg.DeviceProfile) string {
	if !profile.UsesQDUUAutostart() {
		return BusyBox + " pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true; " +
			BusyBox + " pkill -f '/var/run/zteplus/bin/[z]teplus' 2>/dev/null || true"
	}
	killPass := func(sig string) string {
		return fmt.Sprintf(
			`for p in /proc/[0-9]*; do pid=${p#/proc/}; `+
				`[ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue; `+
				`[ -r "$p/cmdline" ] || continue; `+
				`arg0=$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null | sed -n 1p); `+
				`arg1=$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null | sed -n 2p); `+
				`case "$arg0" in /Plugin/zteplus/bin/zteplus|/var/run/zteplus/bin/zteplus) kill %s "$pid" 2>/dev/null || true ;; esac; `+
				`case "$arg1" in /Plugin/apps/zteplus/init.sh) kill %s "$pid" 2>/dev/null || true ;; esac; `+
				`done`,
			sig, sig)
	}
	return killPass("-TERM") + "; sleep 1; " + killPass("-KILL")
}

// stopDropbearCmdForProfile stops dropbear safely without setsid or
// /lxc/lxclower/bin/busybox on QDUU (BusyBox v1.17.2) profiles.
func stopDropbearCmdForProfile(profile ztecfg.DeviceProfile, detached bool) string {
	if !profile.UsesQDUUAutostart() {
		return stopDropbearCmd(detached)
	}
	body := `k() { for p in /proc/[0-9]*; do pid=${p#/proc/}; [ "$pid" = "$$" ] || [ "$pid" = "$PPID" ] && continue; ` +
		`[ -r "$p/cmdline" ] || continue; arg0=$(tr "\000" "\n" < "$p/cmdline" 2>/dev/null | sed -n 1p); ` +
		`case "$arg0" in */dropbear|dropbear) kill "$1" "$pid" 2>/dev/null || true ;; esac; done; }; ` +
		`k -TERM; killall dropbear 2>/dev/null || true; sleep 1; k -KILL; killall -9 dropbear 2>/dev/null || true; rm -f /var/run/dropbear.pid`
	if !detached {
		return body
	}
	return "(/bin/sh -c 'sleep 1; " + body + "' </dev/null >/dev/null 2>&1 &)"
}

func stopTelnetdCmdForProfile(profile ztecfg.DeviceProfile, detached bool) string {
	if !profile.UsesQDUUAutostart() {
		return stopTelnetdCmd(detached)
	}
	body := `killall telnetd 2>/dev/null || true; sleep 1; killall -9 telnetd 2>/dev/null || true`
	if !detached {
		return body
	}
	return "(/bin/sh -c 'sleep 1; " + body + "' </dev/null >/dev/null 2>&1 &)"
}

func startZTEPlusDetachedCmd(profile ztecfg.DeviceProfile) string {
	if !profile.UsesQDUUAutostart() {
		return fmt.Sprintf("%s nohup /bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &", BusyBox, AppDir)
	}
	return fmt.Sprintf("(/bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &)", AppDir)
}

func rebootCmdForProfile(profile ztecfg.DeviceProfile) string {
	if !profile.UsesQDUUAutostart() {
		return "(" + BusyBox + " setsid /bin/sh -c 'sleep 1; sync; /sbin/reboot 2>/dev/null || reboot 2>/dev/null || " + BusyBox + " reboot' </dev/null >/dev/null 2>&1 &)"
	}
	return "(/bin/sh -c 'sleep 1; sync; /sbin/reboot 2>/dev/null || reboot 2>/dev/null' </dev/null >/dev/null 2>&1 &)"
}

func sideStoreCleanupCommandForProfile(profile ztecfg.DeviceProfile) string {
	if !profile.UsesQDUUAutostart() {
		return sideStoreCleanupCommand()
	}
	specs := []string{
		"-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT",
		"-i br0 -o sidestore -d 10.7.0.1/32 -j ACCEPT",
		"-i sidestore -o br0 -s 10.7.0.1/32 -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-d 10.7.0.1/32 -i br0 -o sidestore -m state --state ESTABLISHED,RELATED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m state --state RELATED,ESTABLISHED -j ACCEPT",
		"-s 10.7.0.1/32 -i sidestore -o br0 -m state --state ESTABLISHED,RELATED -j ACCEPT",
	}
	var quoted []string
	for _, s := range specs {
		quoted = append(quoted, shellQuote(s))
	}
	return fmt.Sprintf(
		`for spec in %s; do `+
			`n=0; while [ "$n" -lt 10 ]; do line=$(iptables -t filter -S FORWARD 2>/dev/null | awk -v target="-A FORWARD $spec" '$0 == target { print; exit }'); `+
			`[ -n "$line" ] || break; args=${line#-A FORWARD }; iptables -t filter -D FORWARD $args 2>/dev/null || break; n=$((n+1)); done; `+
			`done; ip link del sidestore 2>/dev/null || true`,
		strings.Join(quoted, " "))
}

func residueCheckCommandForProfile(profile ztecfg.DeviceProfile) string {
	if !profile.UsesQDUUAutostart() {
		return residueCheckCommand()
	}
	return fmt.Sprintf(
		`rc=0; `+
			`if n=$(iptables -t nat -S 2>/dev/null) && m=$(iptables -t mangle -S 2>/dev/null) && f=$(iptables -S 2>/dev/null); then `+
			`c=$(printf '%%s\n%%s\n%%s\n' "$n" "$m" "$f" | grep -Ec 'ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)'); echo "iptables=$c"; `+
			`else echo "iptables=ERR"; rc=1; fi; `+
			`if v6=$(ip6tables -S 2>/dev/null); then `+
			`c=$(printf '%%s\n' "$v6" | grep -Ec 'ZTEPLUS_|(sidestore.*10\.7\.0\.1|10\.7\.0\.1.*sidestore)'); echo "ip6tables=$c"; `+
			`else echo "ip6tables=ERR"; rc=1; fi; `+
			`if [ -e %s ]; then echo "pkg=1"; else echo "pkg=0"; fi; `+
			`if [ -e %s ]; then echo "app=1"; else echo "app=0"; fi; `+
			`if mt=$(mount 2>/dev/null); then `+
			`c=$(printf '%%s\n' "$mt" | grep -c ' /var/run/zteplus '); echo "mount=$c"; `+
			`else echo "mount=ERR"; rc=1; fi; `+
			`[ "$rc" -eq 0 ]`,
		PkgDir, AppDir)
}

func checkResidueForProfile(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile) ([]string, error) {
	if !profile.UsesQDUUAutostart() {
		return checkResidue(ctx, tr)
	}
	out, _, code, err := tr.Run(ctx, residueCheckCommandForProfile(profile))
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("residue check failed (rc=%d): %s", code, truncate(strings.TrimSpace(out), 160))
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
		if val != "0" && val != "1" {
			return nil, fmt.Errorf("residue check returned empty value for %q", key)
		}
		n, convErr := strconv.Atoi(val)
		if convErr != nil || n < 0 {
			return nil, fmt.Errorf("residue check returned invalid value %q for %q", val, key)
		}
		counts[key] = n
	}
	var residue []string
	for _, key := range requiredResidueKeys {
		n, ok := counts[key]
		if !ok {
			return nil, fmt.Errorf("residue check missing required field %q", key)
		}
		if n > 0 {
			residue = append(residue, key)
		}
	}
	return residue, nil
}

// checkQDUUPluginSafe verifies /Plugin/uuplugin is either absent or owned by
// ZTEPlus (contains # ZTEPLUS_QDUU_HOOK). A pre-existing stock/third-party UU
// binary causes an immediate fail-closed error.
func checkQDUUPluginSafe(ctx context.Context, tr Transport) (string, error) {
	q := shellQuote(QDUUPluginPath)
	cmd := fmt.Sprintf("if [ ! -e %s ]; then echo absent; elif [ -d %s ]; then echo dir; elif grep -F %s %s >/dev/null 2>&1; then echo zteplus; else echo foreign; fi",
		q, q, shellQuote(QDUUHookMarker), q)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("workflow: 检查 %s 状态失败: %w", QDUUPluginPath, err)
	}
	if code != 0 {
		return "", fmt.Errorf("workflow: 检查 %s 状态失败（rc=%d）", QDUUPluginPath, code)
	}
	switch strings.TrimSpace(lastNonEmptyLineLite(out)) {
	case "absent":
		return "absent", nil
	case "zteplus":
		return "zteplus", nil
	case "dir":
		return "foreign", fmt.Errorf("workflow: %s 是目录而非可执行文件，拒绝备份或覆盖", QDUUPluginPath)
	case "foreign":
		return "foreign", foreignUUBinaryErr()
	default:
		return "", fmt.Errorf("workflow: 无法确认 %s 归属状态（%q）", QDUUPluginPath, truncate(strings.TrimSpace(out), 80))
	}
}

type qduuHookStatus struct {
	pluginState       string // "absent" | "zteplus" | "foreign"
	pluginIsDir       bool
	hookIsChain       bool
	confState         string // "absent" | "exists" | "empty"
	confContentIsOurs bool
	confIsOurs        bool
	stockBinExists    bool
	stockConfExists   bool
	needsBackupBin    bool
	needsBackupConf   bool
}

func probeQDUUHookStatus(ctx context.Context, tr Transport) (qduuHookStatus, error) {
	var st qduuHookStatus
	q := shellQuote(QDUUPluginPath)
	cmd := fmt.Sprintf("if [ ! -e %s ]; then echo absent; elif [ -d %s ]; then echo dir; elif grep -F %s %s >/dev/null 2>&1; then echo zteplus_v2; elif grep -F %s %s >/dev/null 2>&1; then echo zteplus; else echo foreign; fi",
		q, q, shellQuote(QDUUHookChainVersion), q, shellQuote(QDUUHookMarker), q)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return st, fmt.Errorf("workflow: 检查 %s 状态失败: %w", QDUUPluginPath, err)
	}
	if code != 0 {
		return st, fmt.Errorf("workflow: 检查 %s 状态失败（rc=%d）", QDUUPluginPath, code)
	}
	switch strings.TrimSpace(lastNonEmptyLineLite(out)) {
	case "absent":
		st.pluginState = "absent"
	case "zteplus_v2":
		st.pluginState = "zteplus"
		st.hookIsChain = true
	case "zteplus":
		st.pluginState = "zteplus"
	case "dir":
		st.pluginState = "foreign"
		st.pluginIsDir = true
	case "foreign":
		st.pluginState = "foreign"
	default:
		return st, fmt.Errorf("workflow: 无法确认 %s 归属状态（%q）", QDUUPluginPath, truncate(strings.TrimSpace(out), 80))
	}

	conf, err := probeRemoteFileState(ctx, tr, QDUUConfPath)
	if err != nil {
		return st, err
	}
	st.confState = conf

	stockBin, err := probeRemoteFileState(ctx, tr, QDUUStockBackupPath)
	if err != nil {
		return st, err
	}
	st.stockBinExists = stockBin != "absent"

	stockConf, err := probeRemoteFileState(ctx, tr, QDUUConfStockBackupPath)
	if err != nil {
		return st, err
	}
	st.stockConfExists = stockConf != "absent"

	if conf == "exists" && (st.pluginState == "zteplus" || st.stockBinExists || st.stockConfExists) {
		data, dlErr := downloadFileQDUU(ctx, tr, QDUUConfPath)
		if dlErr == nil && string(data) == QDUUConfContent {
			st.confContentIsOurs = true
			if st.pluginState == "zteplus" || st.stockBinExists {
				st.confIsOurs = true
			}
		}
	}
	return st, nil
}

// isPartialConfOnlyRestore reports the interrupted-restore intermediate state
// where /Plugin/uuplugin was already restored to the stock binary (no
// uuplugin.zteplus-stock left), while /Plugin/uu.conf still holds our
// v99.0.0 content alongside /Plugin/uu.conf.zteplus-stock.
func (st qduuHookStatus) isPartialConfOnlyRestore() bool {
	return !st.pluginIsDir && st.pluginState == "foreign" && !st.stockBinExists && st.stockConfExists && st.confContentIsOurs
}

// isPartialBinAfterConfRestore reports the interrupted-restore intermediate
// state where /Plugin/uu.conf was already restored to stock content (no
// uu.conf.zteplus-stock left), while /Plugin/uuplugin is still our hook
// alongside /Plugin/uuplugin.zteplus-stock.
func (st qduuHookStatus) isPartialBinAfterConfRestore() bool {
	return st.pluginState == "zteplus" && st.stockBinExists && !st.stockConfExists && st.confState != "absent" && !st.confIsOurs
}

func validateQDUUStatusForRestore(st qduuHookStatus) error {
	if st.pluginIsDir {
		return fmt.Errorf("workflow: %s 是目录而非可执行文件，拒绝备份或覆盖", QDUUPluginPath)
	}
	if st.isPartialConfOnlyRestore() || st.isPartialBinAfterConfRestore() {
		return nil
	}
	if st.pluginState == "foreign" {
		return foreignUUBinaryErr()
	}
	if st.confState != "absent" && !st.confIsOurs {
		return foreignUUConfErr()
	}
	return nil
}

// qduuCleanupOrRestoreCmd restores uu.conf BEFORE uuplugin so any mid-way
// interruption leaves our recognizable ZTEPlus hook in place for retry.
func qduuCleanupOrRestoreCmd(hasStockBin, hasStockConf bool) string {
	switch {
	case hasStockBin && hasStockConf:
		return fmt.Sprintf("mv -f %s %s && mv -f %s %s && sync",
			shellQuote(QDUUConfStockBackupPath), shellQuote(QDUUConfPath),
			shellQuote(QDUUStockBackupPath), shellQuote(QDUUPluginPath))
	case hasStockBin:
		return fmt.Sprintf("mv -f %s %s && rm -f %s && sync",
			shellQuote(QDUUStockBackupPath), shellQuote(QDUUPluginPath),
			shellQuote(QDUUConfPath))
	case hasStockConf:
		return fmt.Sprintf("mv -f %s %s && rm -f %s && sync",
			shellQuote(QDUUConfStockBackupPath), shellQuote(QDUUConfPath),
			shellQuote(QDUUPluginPath))
	default:
		return fmt.Sprintf("rm -f %s %s && sync",
			shellQuote(QDUUPluginPath), shellQuote(QDUUConfPath))
	}
}

func qduuCleanupOrRestoreCmdForStatus(st qduuHookStatus) string {
	switch {
	case st.isPartialConfOnlyRestore():
		// Stock /Plugin/uuplugin is already back in place; only finish restoring uu.conf.
		return fmt.Sprintf("mv -f %s %s && sync",
			shellQuote(QDUUConfStockBackupPath), shellQuote(QDUUConfPath))
	case st.isPartialBinAfterConfRestore():
		// Stock /Plugin/uu.conf is already back in place; only finish restoring uuplugin.
		return fmt.Sprintf("mv -f %s %s && sync",
			shellQuote(QDUUStockBackupPath), shellQuote(QDUUPluginPath))
	case st.pluginState == "zteplus":
		return qduuCleanupOrRestoreCmd(st.stockBinExists, st.stockConfExists)
	default:
		return ""
	}
}

const (
	qduuStageHookPath = "/tmp/zteplus-uu-hook.stage"
	qduuStageConfPath = "/tmp/zteplus-uu-conf.stage"
)

type qduuPreUploadRestore struct {
	active       bool
	restoredBin  bool
	restoredConf bool
	hadHookStage bool
	hadConfStage bool
	removedConf  bool
	removedHook  bool
}

// stageAndRestoreQDUUStockBeforeUploadConfig restores backed-up stock UU files
// on /Plugin BEFORE UploadConfig triggers router reboot, while keeping a RAM
// copy of the ZTEPlus hook/conf in /tmp so rollback can cleanly re-arm SSH
// autostart if UploadConfig is rejected.
func stageAndRestoreQDUUStockBeforeUploadConfig(ctx context.Context, tr Transport, st qduuHookStatus) (qduuPreUploadRestore, error) {
	var rec qduuPreUploadRestore
	if !st.stockBinExists && !st.stockConfExists {
		return rec, nil
	}
	cmd := qduuCleanupOrRestoreCmdForStatus(st)
	if cmd == "" {
		return rec, nil
	}
	var stageParts []string
	stageParts = append(stageParts, fmt.Sprintf("rm -f %s %s", shellQuote(qduuStageHookPath), shellQuote(qduuStageConfPath)))
	if st.pluginState == "zteplus" {
		stageParts = append(stageParts, fmt.Sprintf("cp -f %s %s", shellQuote(QDUUPluginPath), shellQuote(qduuStageHookPath)))
		rec.hadHookStage = true
	}
	if st.confState != "absent" && (st.confIsOurs || st.confContentIsOurs) {
		stageParts = append(stageParts, fmt.Sprintf("cp -f %s %s", shellQuote(QDUUConfPath), shellQuote(qduuStageConfPath)))
		rec.hadConfStage = true
	}
	if _, errOut, code, err := tr.Run(ctx, strings.Join(stageParts, " && ")); err != nil {
		return rec, fmt.Errorf("workflow: 暂存当前 ZTEPlus UU 钩子失败: %w", err)
	} else if code != 0 {
		return rec, fmt.Errorf("workflow: 暂存当前 ZTEPlus UU 钩子失败（rc=%d）: %s", code, truncate(strings.TrimSpace(errOut), 160))
	}
	if _, errOut, code, err := tr.Run(ctx, cmd); err != nil {
		return rec, fmt.Errorf("workflow: 导入配置前恢复原厂 UU 文件失败: %w", err)
	} else if code != 0 {
		return rec, fmt.Errorf("workflow: 导入配置前恢复原厂 UU 文件失败（rc=%d）: %s", code, truncate(strings.TrimSpace(errOut), 160))
	}
	rec.active = true
	rec.restoredBin = st.stockBinExists
	rec.restoredConf = st.stockConfExists
	rec.removedConf = st.pluginState == "zteplus" && st.stockBinExists && !st.stockConfExists && !st.isPartialBinAfterConfRestore()
	rec.removedHook = st.pluginState == "zteplus" && !st.stockBinExists && st.stockConfExists
	return rec, nil
}

func rollbackQDUUStockAfterUploadConfigFail(ctx context.Context, tr Transport, rec qduuPreUploadRestore) {
	if !rec.active {
		return
	}
	var cmds []string
	if rec.restoredBin {
		cmds = append(cmds, fmt.Sprintf("if [ -e %s ] && [ ! -e %s ]; then mv -f %s %s; fi",
			shellQuote(QDUUPluginPath), shellQuote(QDUUStockBackupPath),
			shellQuote(QDUUPluginPath), shellQuote(QDUUStockBackupPath)))
	}
	if rec.hadHookStage && (rec.restoredBin || rec.removedHook) {
		cmds = append(cmds, fmt.Sprintf("if [ -e %s ]; then cp -f %s %s && chmod 0755 %s; fi",
			shellQuote(qduuStageHookPath), shellQuote(qduuStageHookPath), shellQuote(QDUUPluginPath), shellQuote(QDUUPluginPath)))
	}
	if rec.restoredConf {
		cmds = append(cmds, fmt.Sprintf("if [ -e %s ] && [ ! -e %s ]; then mv -f %s %s; fi",
			shellQuote(QDUUConfPath), shellQuote(QDUUConfStockBackupPath),
			shellQuote(QDUUConfPath), shellQuote(QDUUConfStockBackupPath)))
	}
	if rec.hadConfStage && (rec.restoredConf || rec.removedConf) {
		cmds = append(cmds, fmt.Sprintf("if [ -e %s ]; then cp -f %s %s && chmod 0644 %s; fi",
			shellQuote(qduuStageConfPath), shellQuote(qduuStageConfPath), shellQuote(QDUUConfPath), shellQuote(QDUUConfPath)))
	}
	cmds = append(cmds, fmt.Sprintf("rm -f %s %s && sync", shellQuote(qduuStageHookPath), shellQuote(qduuStageConfPath)))
	_, _, _, _ = tr.Run(ctx, strings.Join(cmds, "; "))
}

func readQDUUEnable(ctx context.Context, tr Transport) (string, error) {
	out, errOut, code, err := tr.Run(ctx, "sendcmd 1 DB p "+QDUUTable+" 2>/dev/null")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("workflow: 无法读取 %s（rc=%d）: %s", QDUUTable, code, truncate(strings.TrimSpace(errOut+" "+out), 160))
	}
	val, _ := switchField([]byte(out), QDUUTable, "0", QDUUEnableField)
	if val == "" {
		return "", fmt.Errorf("workflow: %s 中未读到有效的 %s 字段", QDUUTable, QDUUEnableField)
	}
	return val, nil
}

func setQDUUEnable(ctx context.Context, tr Transport, val string) error {
	trimmed := strings.TrimSpace(val)
	if !isSafeSwitchValue(trimmed) {
		return fmt.Errorf("workflow: %s.%s 目标值 %q 非法", QDUUTable, QDUUEnableField, val)
	}
	cmd := fmt.Sprintf("sendcmd 1 DB set %s 0 %s %s && sendcmd 1 DB save && sync",
		QDUUTable, QDUUEnableField, trimmed)
	if _, errOut, code, err := tr.Run(ctx, cmd); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("workflow: 设置 %s.%s=%s 失败（rc=%d）: %s",
			QDUUTable, QDUUEnableField, trimmed, code, truncate(strings.TrimSpace(errOut), 160))
	}
	return nil
}

// An isolated uu.conf may belong to the factory accelerator. Even alongside
// our hook only the exact companion configuration can be treated as ours.
func inspectQDUUHook(ctx context.Context, tr Transport) (string, bool, error) {
	return inspectQDUUHookWithOptions(ctx, tr, false)
}

func inspectQDUUHookWithOptions(ctx context.Context, tr Transport, chainStockUU bool) (string, bool, error) {
	st, err := inspectQDUUHookPlan(ctx, tr, chainStockUU)
	if err != nil {
		return st.pluginState, false, err
	}
	hasConf := st.confIsOurs || (chainStockUU && st.confState == "exists" && !st.needsBackupConf)
	return st.pluginState, hasConf, nil
}

func inspectQDUUHookPlan(ctx context.Context, tr Transport, chainStockUU bool) (qduuHookStatus, error) {
	st, err := probeQDUUHookStatus(ctx, tr)
	if err != nil {
		return st, err
	}
	if st.pluginIsDir {
		return st, fmt.Errorf("workflow: %s 是目录而非可执行文件，拒绝备份或覆盖", QDUUPluginPath)
	}
	if !chainStockUU {
		if st.pluginState == "foreign" {
			return st, foreignUUBinaryErr()
		}
		if st.confState != "absent" && !st.confIsOurs {
			return st, foreignUUConfErr()
		}
		return st, nil
	}

	// Opt-in Beta chain-load coexistence: never overwrite an existing
	// .zteplus-stock backup, and never clobber our own hook on re-run.
	if st.pluginState == "foreign" {
		if st.stockBinExists {
			return st, fmt.Errorf("workflow: 检测到已有原厂 UU 备份 %s，且 %s 仍为非 ZTEPlus 文件，拒绝覆盖既有备份", QDUUStockBackupPath, QDUUPluginPath)
		}
		st.needsBackupBin = true
	}
	if st.confState != "absent" && !st.confIsOurs {
		if st.confState == "exists" {
			data, dlErr := downloadFileQDUU(ctx, tr, QDUUConfPath)
			if dlErr != nil {
				return st, fmt.Errorf("workflow: 读取 %s 失败，拒绝覆盖或备份: %w", QDUUConfPath, dlErr)
			}
			if string(data) != QDUUConfContent {
				if st.stockConfExists {
					return st, fmt.Errorf("workflow: 检测到已有原厂 UU 配置备份 %s，且 %s 仍为非 ZTEPlus 内容，拒绝覆盖既有备份", QDUUConfStockBackupPath, QDUUConfPath)
				}
				st.needsBackupConf = true
			}
		} else {
			if st.stockConfExists {
				return st, fmt.Errorf("workflow: 检测到已有原厂 UU 配置备份 %s，且 %s 仍为非 ZTEPlus 内容，拒绝覆盖既有备份", QDUUConfStockBackupPath, QDUUConfPath)
			}
			st.needsBackupConf = true
		}
	}
	return st, nil
}

type qduuChanges struct {
	createdConf, createdHook            bool
	backedUpStockBin, backedUpStockConf bool
	restoreEnable                       string
}

// A cancelled sync leaves the outcome of mv unknown. Probe both paths
// so a second recovery pass can also finish a previously interrupted restore.
func restoreStockFile(ctx context.Context, tr Transport, backup, original string) error {
	exists, err := remoteFileExists(ctx, tr, backup)
	if err != nil {
		return fmt.Errorf("检查 %s 失败: %w", backup, err)
	}
	if exists {
		cmd := "mv -f " + shellQuote(backup) + " " + shellQuote(original) + " && sync"
		if _, _, rc, err := runWithMinTimeout(ctx, tr, cmd, liteTelnetWriteTimeout); err != nil {
			return fmt.Errorf("恢复 %s 失败: %w", original, err)
		} else if rc != 0 {
			return fmt.Errorf("恢复 %s 失败（rc=%d）", original, rc)
		}
	}
	if ok, err := remoteFileExists(ctx, tr, original); err != nil {
		return fmt.Errorf("核验 %s 失败: %w", original, err)
	} else if !ok {
		return fmt.Errorf("恢复后未找到 %s", original)
	}
	return nil
}

func (q *qduuChanges) rollbackWithErr(ctx context.Context, tr Transport) error {
	if tr == nil {
		return errors.New("workflow: 回滚 QDUU 变更失败：连接已关闭")
	}
	var errs []error
	if q.restoreEnable != "" {
		if err := setQDUUEnable(ctx, tr, q.restoreEnable); err != nil {
			errs = append(errs, err)
			if isRetryableTelnetError(err) {
				return err
			}
		} else {
			q.restoreEnable = ""
		}
	}
	if q.backedUpStockBin {
		if err := restoreStockFile(ctx, tr, QDUUStockBackupPath, QDUUPluginPath); err != nil {
			errs = append(errs, err)
			if isRetryableTelnetError(err) {
				return errors.Join(errs...)
			}
		} else {
			q.backedUpStockBin = false
		}
	} else if q.createdHook {
		if state, err := checkQDUUPluginSafe(ctx, tr); err != nil {
			errs = append(errs, err)
		} else if state == "zteplus" {
			if _, _, code, err := runWithMinTimeout(ctx, tr, "rm -f "+shellQuote(QDUUPluginPath)+" && sync", liteTelnetWriteTimeout); err != nil || code != 0 {
				errs = append(errs, fmt.Errorf("清理 %s 失败（rc=%d, err=%v）", QDUUPluginPath, code, err))
			}
		}
	}
	if q.backedUpStockConf {
		if err := restoreStockFile(ctx, tr, QDUUConfStockBackupPath, QDUUConfPath); err != nil {
			errs = append(errs, err)
			if isRetryableTelnetError(err) {
				return errors.Join(errs...)
			}
		} else {
			q.backedUpStockConf = false
		}
	} else if q.createdConf {
		if data, err := downloadFileQDUU(ctx, tr, QDUUConfPath); err == nil && string(data) == QDUUConfContent {
			if _, _, code, err := runWithMinTimeout(ctx, tr, "rm -f "+shellQuote(QDUUConfPath)+" && sync", liteTelnetWriteTimeout); err != nil || code != 0 {
				errs = append(errs, fmt.Errorf("清理 %s 失败（rc=%d, err=%v）", QDUUConfPath, code, err))
			}
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func deployQDUUHook(ctx context.Context, tr Transport, host string) error {
	return deployQDUUHookWithOptions(ctx, tr, host, false)
}

func deployQDUUHookWithOptions(ctx context.Context, tr Transport, host string, chainStockUU bool) error {
	var q qduuChanges
	if err := q.deployWithOptions(ctx, tr, host, chainStockUU); err != nil {
		rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return errors.Join(err, q.rollbackWithErr(rbCtx, tr))
	}
	return nil
}

func (q *qduuChanges) deploy(ctx context.Context, tr Transport, host string) error {
	return q.deployWithOptions(ctx, tr, host, false)
}

func (q *qduuChanges) deployWithOptions(ctx context.Context, tr Transport, host string, chainStockUU bool) error {
	st, err := inspectQDUUHookPlan(ctx, tr, chainStockUU)
	if err != nil {
		return err
	}
	if st.needsBackupConf {
		q.backedUpStockConf = true
		mvConfCmd := fmt.Sprintf("mv %s %s && sync", shellQuote(QDUUConfPath), shellQuote(QDUUConfStockBackupPath))
		if _, errOut, code, mvErr := runWithMinTimeout(ctx, tr, mvConfCmd, liteTelnetWriteTimeout); mvErr != nil {
			return fmt.Errorf("workflow: 备份原厂 %s 失败: %w", QDUUConfPath, mvErr)
		} else if code != 0 {
			return fmt.Errorf("workflow: 备份原厂 %s 失败（rc=%d）: %s", QDUUConfPath, code, truncate(strings.TrimSpace(errOut), 160))
		}
		if err := uploadFileQDUU(ctx, tr, host, QDUUConfPath, []byte(QDUUConfContent), 0o644); err != nil {
			return fmt.Errorf("workflow: 写入 %s 失败: %w", QDUUConfPath, err)
		}
	} else if st.confState == "absent" {
		q.createdConf = true
		if err := uploadFileQDUU(ctx, tr, host, QDUUConfPath, []byte(QDUUConfContent), 0o644); err != nil {
			return fmt.Errorf("workflow: 写入 %s 失败: %w", QDUUConfPath, err)
		}
	}

	if st.needsBackupBin {
		q.backedUpStockBin = true
		mvBinCmd := fmt.Sprintf("mv %s %s && (chmod +x %s 2>/dev/null || true) && sync",
			shellQuote(QDUUPluginPath), shellQuote(QDUUStockBackupPath), shellQuote(QDUUStockBackupPath))
		if _, errOut, code, mvErr := runWithMinTimeout(ctx, tr, mvBinCmd, liteTelnetWriteTimeout); mvErr != nil {
			return fmt.Errorf("workflow: 备份原厂 %s 失败: %w", QDUUPluginPath, mvErr)
		} else if code != 0 {
			return fmt.Errorf("workflow: 备份原厂 %s 失败（rc=%d）: %s", QDUUPluginPath, code, truncate(strings.TrimSpace(errOut), 160))
		}
		if err := uploadFileQDUU(ctx, tr, host, QDUUPluginPath, []byte(qduuChainHookScript), 0o755); err != nil {
			return fmt.Errorf("workflow: 写入 %s 失败: %w", QDUUPluginPath, err)
		}
	} else if st.pluginState == "absent" {
		q.createdHook = true
		hookContent := qduuHookScript
		if st.stockBinExists {
			// Recover cleanly from an interrupted chain-load install where the
			// stock binary was already renamed to .zteplus-stock before V2 hook
			// upload completed.
			hookContent = qduuChainHookScript
		}
		if err := uploadFileQDUU(ctx, tr, host, QDUUPluginPath, []byte(hookContent), 0o755); err != nil {
			return fmt.Errorf("workflow: 写入 %s 失败: %w", QDUUPluginPath, err)
		}
	} else if st.pluginState == "zteplus" && st.stockBinExists && !st.hookIsChain {
		// Self-heal a V1 hook found alongside an existing stock UU backup.
		if err := uploadFileQDUU(ctx, tr, host, QDUUPluginPath, []byte(qduuChainHookScript), 0o755); err != nil {
			return fmt.Errorf("workflow: 升级链式自启钩子 %s 失败: %w", QDUUPluginPath, err)
		}
	}
	return nil
}

func (q *qduuChanges) enable(ctx context.Context, tr Transport, host string) error {
	return q.enableWithOptions(ctx, tr, host, false)
}

func (q *qduuChanges) enableWithOptions(ctx context.Context, tr Transport, host string, chainStockUU bool) error {
	// Snapshot the live flag after any SSH bootstrap, not the pre-SSH factory value.
	orig, err := readQDUUEnable(ctx, tr)
	if err != nil {
		return err
	}
	if err = q.deployWithOptions(ctx, tr, host, chainStockUU); err != nil {
		return err
	}
	if orig == "1" {
		return nil
	}
	q.restoreEnable = orig
	return setQDUUEnable(ctx, tr, "1")
}

// disableQDUUAutostart restores QDCfg.QdUUplugindEnable and removes
// /Plugin/uuplugin + /Plugin/uu.conf (or restores backed-up stock UU binaries
// when .zteplus-stock exists) ONLY if /Plugin/uuplugin carries the
// # ZTEPLUS_QDUU_HOOK ownership marker.
func disableQDUUAutostart(ctx context.Context, tr Transport, origVal string) error {
	st, err := probeQDUUHookStatus(ctx, tr)
	if err != nil {
		return err
	}
	if err := validateQDUUStatusForRestore(st); err != nil {
		return err
	}
	target := strings.TrimSpace(origVal)
	if target == "" {
		target = "0"
	}
	if err := setQDUUEnable(ctx, tr, target); err != nil {
		return err
	}
	if cmd := qduuCleanupOrRestoreCmdForStatus(st); cmd != "" {
		if _, errOut, code, rmErr := tr.Run(ctx, cmd); rmErr != nil {
			return rmErr
		} else if code != 0 {
			return fmt.Errorf("workflow: 清理/恢复 ZTEPlus UU 自启钩子失败（rc=%d）: %s", code, truncate(strings.TrimSpace(errOut), 160))
		}
	}
	return nil
}

func resolveDropbearARM64XZ(opts SetupSSHOptions, emit ProgressFunc) ([]byte, string, error) {
	if p := strings.TrimSpace(opts.DropbearPath); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, "", fmt.Errorf("workflow: 无法读取指定的 ARM64 dropbear XZ 文件 %s: %w", p, err)
		}
		if !isValidXZ(raw) {
			return nil, "", fmt.Errorf("workflow: 指定的 %s 不是有效的 XZ 文件（SR7011 需要静态 ARM64 dropbear-arm64.xz）", p)
		}
		return raw, "local:" + p, nil
	}
	raw, err := EmbeddedDropbearARM64XZ()
	if err != nil {
		return nil, "", err
	}
	Emit(emit, StepSSH, TotalSteps, "使用内置静态 ARM64 Dropbear 运行时", "dropbear-arm64.xz", LevelInfo, 40)
	return raw, "embedded:dropbear-arm64", nil
}

func (s sshStartup) staticARM64FlashPeak(dropbearXZLen, authLen int64) int64 {
	rawEst := dropbearXZLen * 3
	if rawEst < 384*1024 {
		rawEst = 384 * 1024
	}
	if authLen < 1024 {
		authLen = 1024
	}
	return rawEst + authLen +
		int64(len(ssh32StartScriptARM64)+len(ssh32StopScriptARM64)) + s.flashBytes() +
		64*1024
}

func verifyRemoteARM64ELF(ctx context.Context, tr Transport, elfPath string) error {
	cmd := fmt.Sprintf("hexdump -n 20 -e '20/1 \"%%02x\"' %s 2>/dev/null", shellQuote(elfPath))
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return fmt.Errorf("workflow: 校验 ARM64 ELF 头失败: %w", err)
	}
	if code != 0 {
		return fmt.Errorf("workflow: 校验 ARM64 ELF 头失败（rc=%d）", code)
	}
	hdr := strings.ToLower(strings.Join(strings.Fields(out), ""))
	// ELF64 little-endian (7f454c460201) + EM_AARCH64 (0x00b7 LE = b700 at offset 18..20).
	if len(hdr) < 40 || !strings.HasPrefix(hdr, "7f454c460201") || hdr[36:40] != "b700" {
		return fmt.Errorf("workflow: %s 不是有效的 ELF64 LE AArch64 可执行文件（ELF 头 %q）", elfPath, truncate(hdr, 24))
	}
	return nil
}

func readDropbearHostKeyFingerprintForProfile(ctx context.Context, tr Transport, profile ztecfg.DeviceProfile) (string, error) {
	if !profile.StaticDropbearARM64 {
		return readDropbearHostKeyFingerprint(ctx, tr)
	}
	cmd := fmt.Sprintf(
		`for k in %s/host_ed25519 %s/dbd/dropbear_ed25519_host_key; do `+
			`[ -s "$k" ] || continue; `+
			`%s/dropbearkey -y -f "$k" 2>/dev/null && break; `+
			`done`,
		SSH32Dir, SSH32Dir, SSH32Dir)
	out, _, code, err := tr.Run(ctx, cmd)
	if err != nil {
		return "", err
	}
	if code != 0 && strings.TrimSpace(out) == "" {
		return "", fmt.Errorf("dropbearkey -y failed (rc=%d)", code)
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if fp, parseErr := sshParseAuthorizedKey(line); parseErr == nil {
			return fp, nil
		}
	}
	return "", fmt.Errorf("no parseable host public key in dropbearkey output")
}

func uploadFileQDUU(ctx context.Context, tr Transport, host, remotePath string, data []byte, perm uint32) error {
	return uploadFileLiteWithBusyBox(ctx, tr, host, remotePath, data, perm, "")
}

func downloadFileQDUU(ctx context.Context, tr Transport, remotePath string) ([]byte, error) {
	return downloadFileLiteWithBusyBox(ctx, tr, remotePath, "")
}

func verifyRemotePayloadQDUU(ctx context.Context, tr Transport, remotePath string, data []byte) error {
	return verifyRemotePayloadWithBusyBox(ctx, tr, remotePath, data, "")
}

func readRemoteInstallRecordLite(ctx context.Context, tr Transport) (*installRecord, error) {
	raw, err := downloadFileQDUU(ctx, tr, RemoteRecordPath)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil, err
	}
	return parseInstallRecordBytes(raw)
}

func readSSHCompanionMetaLite(ctx context.Context, tr Transport) (*sshCompanionMeta, error) {
	raw, err := downloadFileQDUU(ctx, tr, SSHMetaPath)
	if err != nil || len(strings.TrimSpace(string(raw))) == 0 {
		return nil, err
	}
	return parseSSHCompanionMetaBytes(raw)
}

func writeSSHCompanionMetaLite(ctx context.Context, tr Transport, host string, m sshCompanionMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return uploadFileQDUU(ctx, tr, host, SSHMetaPath, append(data, '\n'), 0o600)
}

func readRemoteAuthorizedKeysQDUU(ctx context.Context, tr Transport, authPath string) ([]byte, bool, error) {
	chkOut, _, chkCode, chkErr := tr.Run(ctx, fmt.Sprintf("test -f %s && echo yes || echo no", shellQuote(authPath)))
	if chkErr != nil {
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 检查远端 authorized_keys 状态失败，已中止以防覆盖已有设备公钥: %w", chkErr),
		}
	}
	if chkCode != 0 {
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 检查远端 authorized_keys 状态失败（rc=%d），已中止以防覆盖已有设备公钥", chkCode),
		}
	}
	switch strings.TrimSpace(lastNonEmptyLineLite(chkOut)) {
	case "yes":
		existing, dlErr := downloadFileQDUU(ctx, tr, authPath)
		if dlErr != nil {
			return nil, false, &authKeysReadError{
				err: fmt.Errorf("workflow: 读取远端 authorized_keys 失败，已中止以防覆盖已有设备公钥: %w", dlErr),
			}
		}
		return existing, true, nil
	case "no":
		return nil, false, nil
	default:
		return nil, false, &authKeysReadError{
			err: fmt.Errorf("workflow: 无法确认远端 authorized_keys 状态（%q），已中止以防覆盖已有设备公钥", truncate(strings.TrimSpace(chkOut), 80)),
		}
	}
}

func tryQDUUSSHFastPath(ctx context.Context, write Transport, deps Deps, host string, probeReq Request, authorizedLine string) (Transport, error) {
	authPath := SSH32Dir + "/dbd/authorized_keys"
	existing, existed, err := readRemoteAuthorizedKeysQDUU(ctx, write, authPath)
	if err != nil {
		return nil, err
	}
	merged := mergeAuthorizedKeys(existing, authorizedLine)

	if _, _, code, mkErr := write.Run(ctx, "mkdir -p "+SSH32Dir+"/dbd"); mkErr != nil {
		return nil, mkErr
	} else if code != 0 {
		return nil, fmt.Errorf("workflow: 无法创建 %s/dbd（rc=%d）", SSH32Dir, code)
	}
	if upErr := uploadFileQDUU(ctx, write, host, authPath, merged, 0o600); upErr != nil {
		return nil, fmt.Errorf("workflow: 写入 authorized_keys 失败: %w", upErr)
	}
	failWithRollback := func(origErr error) (Transport, error) {
		if rbErr := restoreAuthorizedKeysWithDetachedCtx(ctx, write, host, authPath, existing, existed, true); rbErr != nil {
			return nil, errors.Join(origErr, rbErr)
		}
		return nil, origErr
	}
	chmodCmd := fmt.Sprintf("chmod 0700 %s %s/dbd && chmod 0600 %s/dbd/authorized_keys", SSH32Dir, SSH32Dir, SSH32Dir)
	if _, _, code, chmodErr := write.Run(ctx, chmodCmd); chmodErr != nil {
		return failWithRollback(chmodErr)
	} else if code != 0 {
		return failWithRollback(fmt.Errorf("workflow: 设置 authorized_keys 权限失败（rc=%d）", code))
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

	if _, _, code, startErr := write.Run(ctx, "/bin/sh "+SSH32Dir+"/start.sh 2>&1"); startErr != nil {
		return failWithRollback(startErr)
	} else if code != 0 {
		return failWithRollback(fmt.Errorf("workflow: dropbear 启动脚本失败（rc=%d）", code))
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
	return failWithRollback(fmt.Errorf("workflow: 快速追加 SSH 公钥后登录验证失败: %v", probeErr))
}

func setupStaticARM64SSH(
	ctx context.Context,
	req Request,
	deps Deps,
	opts SetupSSHOptions,
	profile ztecfg.DeviceProfile,
	backup *BackupResult,
	write Transport,
	telnetBootstrapped bool,
	preflight sshPreflightFunc,
	emit ProgressFunc,
) (_ *SSHResult, retErr error) {
	host := req.HostOrDefault()
	res := &SSHResult{PluginInfoRow: -1}
	if backup != nil {
		res.BackupDir = backup.Dir
	}

	startup, err := inspectSSHStartupWithOptions(ctx, write, profile, opts.ChainStockUU, res, emit)
	if err != nil {
		return nil, err
	}
	rbTransport := write
	var closeRecovery func()
	var replacedWrite Transport
	var verifyToClose Transport
	sshCommitted := false
	replaceWrite := func(fresh Transport) {
		// reconnectOpenTelnet already closed the previous write transport.
		write = fresh
		rbTransport = fresh
		replacedWrite = fresh
	}
	clearWrite := func() {
		write = nil
		rbTransport = nil
		replacedWrite = nil
	}
	defer func() {
		if !sshCommitted {
			if rbErr := startup.recoverStartup(rbTransport, telnetBootstrapped, req, deps, backup); rbErr != nil {
				retErr = errors.Join(retErr, rbErr)
			}
		}
		if closeRecovery != nil {
			closeRecovery()
		}
		if verifyToClose != nil {
			_ = verifyToClose.Close()
		}
		if replacedWrite != nil {
			_ = replacedWrite.Close()
		}
	}()
	preDir, dirErr := remoteDirExists(ctx, write, SSH32Dir)
	if dirErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(dirErr) {
		if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
			replaceWrite(fresh)
			preDir, dirErr = remoteDirExists(ctx, write, SSH32Dir)
		} else {
			clearWrite()
		}
	}
	if dirErr != nil {
		return nil, fmt.Errorf("workflow: 无法确认 %s 是否已存在，已中止以保护原有密钥: %w", SSH32Dir, dirErr)
	}
	res.PreExistingDir = preDir
	existingMeta, _ := readSSHCompanionMetaLite(ctx, write)

	fastPathReady := false
	if res.PreExistingDir && startup.ready &&
		opts.DropbearPath == "" && opts.DropbearURL == "" &&
		!opts.ReplaceAllKeys && !opts.ForceReinstall {
		probeCmd := fmt.Sprintf("test -x %s/dropbear && test -x %s/start.sh && grep 'sync_dev_nodes' %s/start.sh >/dev/null 2>&1 && echo ready || echo missing",
			SSH32Dir, SSH32Dir, SSH32Dir)
		if !profile.UsesQDUUAutostart() {
			probeCmd = "test -x " + SSH32AppDir + "/start.sh && " + probeCmd
		}
		if probeOut, _, probeCode, probeErr := write.Run(ctx, probeCmd); probeErr == nil && probeCode == 0 && strings.TrimSpace(lastNonEmptyLineLite(probeOut)) == "ready" {
			fastPathReady = true
		}
	}

	var (
		dropbearXZ []byte
		source     string
		sshPeak    int64
		free       int64
		dfErr      error
	)
	if fastPathReady {
		const fastAuthPeak = int64(4096)
		if preflight != nil {
			if err := preflight(ctx, write, fastAuthPeak); err != nil {
				return nil, err
			}
		}
		free, dfErr = dfBytes(ctx, write, PluginRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
		}
		if free-fastAuthPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 追加 SSH 公钥预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(fastAuthPeak), humanBytes(free), humanBytes(free-fastAuthPeak), humanBytes(FlashFloorBytes))
		}
	} else {
		dropbearXZ, source, err = resolveDropbearARM64XZ(opts, emit)
		if err != nil {
			return nil, err
		}
		res.DropbearSource = source
		sshPeak = startup.staticARM64FlashPeak(int64(len(dropbearXZ)), 1024)
		if preflight != nil {
			if err := preflight(ctx, write, sshPeak); err != nil {
				return nil, err
			}
		}
		free, dfErr = dfBytes(ctx, write, PluginRoot)
		if dfErr != nil {
			return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
		}
		if free-sshPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 ARM64 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(sshPeak), humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
		}
	}

	// 2) Reuse or rotate Ed25519 key safely (old key preserved until new key verifies).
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
	if reused {
		Emit(emit, StepSSH, TotalSteps, "沿用本机已有 SSH 密钥", kp.Fingerprint, LevelInfo, 35)
	} else {
		Emit(emit, StepSSH, TotalSteps, "已生成本机专属 SSH 密钥", kp.Fingerprint, LevelInfo, 35)
	}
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
		verify, probeErr = tryQDUUSSHFastPath(ctx, write, deps, host, probeReq, authorizedLine)
		if probeErr == nil && verify != nil {
			res.FastPathUsed = true
			res.DropbearSource = "existing:router"
			Emit(emit, StepUpload, TotalSteps, "已快速追加本机 SSH 公钥（跳过重复上传 Dropbear）", SSH32Dir+"/dbd/authorized_keys", LevelInfo, 60)
		} else {
			var readAbort *authKeysReadError
			if errors.As(probeErr, &readAbort) || errors.Is(probeErr, sshclient.ErrHostKeyChanged) || ctx.Err() != nil {
				return nil, probeErr
			}
			if telnetBootstrapped && isRetryableTelnetError(probeErr) {
				Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥时 Telnet 连接异常，正在重连", safeErr(probeErr), LevelWarn, 41)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					replaceWrite(fresh)
				} else {
					clearWrite()
					return nil, fmt.Errorf("workflow: 快速追加 SSH 公钥超时且 Telnet 重连失败: %w", probeErr)
				}
			}
			Emit(emit, StepSSH, TotalSteps, "快速追加 SSH 公钥验证未通过，将回退到完整重新部署 Dropbear", safeErr(probeErr), LevelWarn, 42)
			fastPathReady = false
			verify = nil
			probeErr = nil
			dropbearXZ, source, err = resolveDropbearARM64XZ(opts, emit)
			if err != nil {
				return nil, err
			}
			res.DropbearSource = source
			sshPeak = startup.staticARM64FlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1))
			if preflight != nil {
				if err := preflight(ctx, write, sshPeak); err != nil {
					return nil, err
				}
			}
			free, dfErr = dfBytes(ctx, write, PluginRoot)
			if dfErr != nil {
				return nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
			}
			if free-sshPeak < FlashFloorBytes {
				return nil, fmt.Errorf("%w: 部署 ARM64 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
					ErrFlashFloor, humanBytes(sshPeak), humanBytes(free), humanBytes(free-sshPeak), humanBytes(FlashFloorBytes))
			}
		}
	}

	if !fastPathReady {
		if exactPeak := startup.staticARM64FlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1)); exactPeak > sshPeak && free-exactPeak < FlashFloorBytes {
			return nil, fmt.Errorf("%w: 部署 ARM64 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
				ErrFlashFloor, humanBytes(exactPeak), humanBytes(free), humanBytes(free-exactPeak), humanBytes(FlashFloorBytes))
		}
		if res.PreExistingDir {
			if _, _, code, err := write.Run(ctx, "rm -rf "+QDUUSSHPrevDir+" && cp -a "+SSH32Dir+" "+QDUUSSHPrevDir); err != nil || code != 0 {
				return nil, fmt.Errorf("workflow: 无法备份已存在的 %s，拒绝覆盖", SSH32Dir)
			}
		}
		rollbackPreExisting := func() error {
			if !res.PreExistingDir {
				return nil
			}
			rbCtx, rbCancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer rbCancel()
			rbTr, rbClose, rbConnErr := acquireRecoveryTransport(rbCtx, write, telnetBootstrapped, req, deps, backup)
			if rbConnErr != nil {
				return fmt.Errorf("回滚原 %s 失败（无法重连路由器）: %w", SSH32Dir, rbConnErr)
			}
			if rbClose != nil {
				// Keep the recovery connection for the deferred UU restore.
				rbTransport, closeRecovery = rbTr, rbClose
			}
			if _, _, rbCode, rbErr := rbTr.Run(rbCtx, "if [ -d "+QDUUSSHPrevDir+" ]; then rm -rf "+SSH32Dir+" && mv "+QDUUSSHPrevDir+" "+SSH32Dir+"; else exit 2; fi"); rbErr != nil || rbCode != 0 {
				return fmt.Errorf("回滚原 %s 失败（rc=%d, err=%v）", SSH32Dir, rbCode, rbErr)
			}
			_, _, _, _ = rbTr.Run(rbCtx, "/bin/sh "+SSH32Dir+"/start.sh 2>/dev/null || true")
			return nil
		}
		failWithRollback := func(err error) (*SSHResult, error) {
			if telnetBootstrapped && write != nil && (isRetryableTelnetError(err) || ctx.Err() != nil) {
				_ = write.Close()
				clearWrite()
			}
			if rbErr := rollbackPreExisting(); rbErr != nil {
				return nil, errors.Join(err, rbErr)
			}
			return nil, err
		}
		Emit(emit, StepUpload, TotalSteps, "正在上传静态 ARM64 dropbear 运行时", "BusyBox v1.17.2 免 base64 传输", LevelInfo, 45)
		stageDropbearXZ := QDUUStageDir + "/dropbear-arm64.xz"
		defer func() {
			if write != nil {
				_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(stageDropbearXZ))
			}
		}()
		uploadCtx := withLiteHTTPPullState(ctx)
		dropbearInstalled := false
		deployStaticARM64Tree := func() error {
			if _, _, code, err := runWithMinTimeout(uploadCtx, write, "mkdir -p "+SSH32Dir+" "+SSH32Dir+"/dbd "+QDUUStageDir, liteTelnetWriteTimeout); err != nil {
				return err
			} else if code != 0 {
				return fmt.Errorf("workflow: 无法创建 %s 或暂存目录（rc=%d）", SSH32Dir, code)
			}
			if !dropbearInstalled {
				if err := uploadFileQDUU(uploadCtx, write, host, stageDropbearXZ, dropbearXZ, 0o644); err != nil {
					return fmt.Errorf("workflow: 上传 %s 失败: %w", stageDropbearXZ, err)
				}
				targetBin := SSH32Dir + "/dropbear"
				tmpBin := targetBin + ".new"
				if _, errOut, code, err := runWithMinTimeout(uploadCtx, write, fmt.Sprintf("xzcat %s > %s", shellQuote(stageDropbearXZ), shellQuote(tmpBin)), liteTelnetWriteTimeout); err != nil {
					if !isRetryableTelnetError(err) {
						_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(tmpBin))
					}
					return err
				} else if code != 0 {
					_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(tmpBin))
					return fmt.Errorf("workflow: 解压 dropbear-arm64.xz 失败（rc=%d）: %s", code, truncate(strings.TrimSpace(errOut), 160))
				}
				if err := verifyRemoteARM64ELF(uploadCtx, write, tmpBin); err != nil {
					if !isRetryableTelnetError(err) {
						_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(tmpBin))
					}
					return err
				}
				if _, _, code, err := runWithMinTimeout(uploadCtx, write, fmt.Sprintf("chmod 0755 %s && mv -f %s %s && ln -sf dropbear %s/dropbearkey",
					shellQuote(tmpBin), shellQuote(tmpBin), shellQuote(targetBin), SSH32Dir), liteTelnetWriteTimeout); err != nil {
					if !isRetryableTelnetError(err) {
						_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(tmpBin))
					}
					return err
				} else if code != 0 {
					_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(tmpBin))
					return fmt.Errorf("workflow: 安装 ARM64 dropbear 二进制失败（rc=%d）", code)
				}
				dropbearInstalled = true
				_, _, _, _ = write.Run(ctx, "rm -f "+shellQuote(stageDropbearXZ))
			}
			if err := uploadFileQDUU(uploadCtx, write, host, SSH32Dir+"/start.sh", []byte(ssh32StartScriptARM64), 0o755); err != nil {
				return fmt.Errorf("workflow: 上传 %s/start.sh 失败: %w", SSH32Dir, err)
			}
			if err := uploadFileQDUU(uploadCtx, write, host, SSH32Dir+"/stop.sh", []byte(ssh32StopScriptARM64), 0o755); err != nil {
				return fmt.Errorf("workflow: 上传 %s/stop.sh 失败: %w", SSH32Dir, err)
			}
			authPath := SSH32Dir + "/dbd/authorized_keys"
			var authData []byte
			if opts.ReplaceAllKeys {
				authData = []byte(strings.TrimSpace(authorizedLine) + "\n")
			} else {
				existing, _, readErr := readRemoteAuthorizedKeysQDUU(uploadCtx, write, authPath)
				if readErr != nil {
					return readErr
				}
				authData = mergeAuthorizedKeys(existing, authorizedLine)
			}
			if err := uploadFileQDUU(uploadCtx, write, host, authPath, authData, 0o600); err != nil {
				return fmt.Errorf("workflow: 写入 authorized_keys 失败: %w", err)
			}
			if _, _, code, err := runWithMinTimeout(uploadCtx, write, fmt.Sprintf(
				"chmod 0700 %s %s/dbd; chmod 0600 %s; chmod 0755 %s/dropbear %s/*.sh",
				SSH32Dir, SSH32Dir, authPath, SSH32Dir, SSH32Dir), liteTelnetWriteTimeout); err != nil {
				return err
			} else if code != 0 {
				return fmt.Errorf("workflow: 设置 ssh32 权限失败（rc=%d）", code)
			}
			return startup.deploy(uploadCtx, write, host)
		}
		if err := deployStaticARM64Tree(); err != nil {
			if telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(err) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 写入超时或连接中断，等待闪存稳定后自动重连重试", safeErr(err), LevelWarn, 50)
				if sleepErr := deps.sleep(ctx, 2*time.Second); sleepErr == nil {
					if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
						replaceWrite(fresh)
						if startup.qduu {
							if rbErr := startup.rollbackWithErr(ctx, write); rbErr != nil {
								return failWithRollback(errors.Join(err, fmt.Errorf("重试前清理 QDUU 状态失败: %w", rbErr)))
							}
							startup.qduuChanges = qduuChanges{}
						}
						if _, _, rc, cleanErr := write.Run(ctx, fmt.Sprintf("rm -f %s %s/*.new %s/*.tmp %s/*.b64 %s/dbd/*.tmp %s/dbd/*.b64",
							shellQuote(stageDropbearXZ), SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir, SSH32Dir)); cleanErr != nil {
							return failWithRollback(fmt.Errorf("重试前清理临时文件失败: %w", cleanErr))
						} else if rc != 0 {
							return failWithRollback(fmt.Errorf("重试前清理临时文件失败（rc=%d）", rc))
						}
						if dropbearInstalled {
							okBin, exErr := remoteFileExists(ctx, write, SSH32Dir+"/dropbear")
							if exErr != nil {
								_ = write.Close()
								clearWrite()
								return failWithRollback(fmt.Errorf("重试前核验已上传文件失败: %w", exErr))
							}
							if !okBin {
								dropbearInstalled = false
							}
						}
						var retryPeak int64
						if dropbearInstalled {
							retryPeak = int64(len(ssh32StartScriptARM64)+len(ssh32StopScriptARM64)+len(authorizedLine)+1) + startup.flashBytes() + 32*1024
						} else {
							retryPeak = startup.staticARM64FlashPeak(int64(len(dropbearXZ)), int64(len(authorizedLine)+1))
						}
						retryFree, retryDFErr := dfBytes(ctx, write, PluginRoot)
						if retryDFErr != nil {
							err = fmt.Errorf("workflow: 重试前无法读取 /Plugin 剩余空间: %w", retryDFErr)
						} else if retryFree-retryPeak < FlashFloorBytes {
							err = fmt.Errorf("%w: 重试部署 ARM64 ssh32 预计占用 %s，/Plugin 剩余 %s，写入后仅剩 %s（底线 %s）",
								ErrFlashFloor, humanBytes(retryPeak), humanBytes(retryFree), humanBytes(retryFree-retryPeak), humanBytes(FlashFloorBytes))
						} else {
							err = deployStaticARM64Tree()
						}
					} else {
						clearWrite()
					}
				}
			}
			if err != nil {
				return failWithRollback(err)
			}
		}
		Emit(emit, StepUpload, TotalSteps, "已部署静态 ARM64 Dropbear", SSH32Dir, LevelInfo, 55)

		startCmd := "/bin/sh " + SSH32Dir + "/start.sh 2>&1"
		if telnetBootstrapped {
			stopErr := stopBeforeStart(ctx, write, stopDropbearCmdForProfile(profile, false))
			if stopErr != nil && ctx.Err() == nil && isRetryableTelnetError(stopErr) {
				Emit(emit, StepSSH, TotalSteps, "Telnet 连接中断，正在自动重连", safeErr(stopErr), LevelWarn, 56)
				if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
					replaceWrite(fresh)
					stopErr = stopBeforeStart(ctx, write, stopDropbearCmdForProfile(profile, false))
				} else {
					clearWrite()
					return failWithRollback(fmt.Errorf("workflow: 停止旧 Dropbear 时 Telnet 断开且重连失败: %w", stopErr))
				}
			}
			if stopErr != nil {
				return failWithRollback(stopErr)
			}
		}
		_, _, code, startErr := runWithMinTimeout(ctx, write, startCmd, liteTelnetWriteTimeout)
		if startErr != nil && telnetBootstrapped && ctx.Err() == nil && isRetryableTelnetError(startErr) {
			Emit(emit, StepSSH, TotalSteps, "启动 SSH 时 Telnet 连接中断，正在自动重连重试", safeErr(startErr), LevelWarn, 57)
			if fresh, ok := reconnectOpenTelnet(ctx, write, req, deps, backup); ok {
				replaceWrite(fresh)
				_, _, code, startErr = runWithMinTimeout(ctx, write, startCmd, liteTelnetWriteTimeout)
			} else {
				clearWrite()
			}
		}
		if startErr != nil {
			return failWithRollback(startErr)
		} else if code != 0 {
			return failWithRollback(fmt.Errorf("workflow: dropbear 启动脚本失败（rc=%d）", code))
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
			diagSuffix := diagnoseSSHVerifyFailure(ctx, write, probeErr, emit)
			if rbErr := rollbackPreExisting(); rbErr != nil {
				return nil, fmt.Errorf("%w: 新的 SSH 密钥无法登录且恢复原状失败（%w）: %v%s", ErrSSHNotVerified, rbErr, probeErr, diagSuffix)
			}
			return nil, fmt.Errorf("%w: 新的 SSH 密钥无法登录，已保留原状: %v%s", ErrSSHNotVerified, probeErr, diagSuffix)
		}
		if res.PreExistingDir {
			_, _, _, _ = write.Run(ctx, "rm -rf "+QDUUSSHPrevDir)
		}
	}
	verifyToClose = verify
	rbTransport = verify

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
		if fp, fpErr := readDropbearHostKeyFingerprintForProfile(ctx, verify, profile); fpErr == nil && fp != "" {
			res.HostKeyFingerprint = fp
		}
	}
	Emit(emit, StepVerify, TotalSteps, "SSH 登录验证通过", firstNonEmpty(res.User, "Z500_w9bZ"), LevelInfo, 70)

	if err := startup.activate(ctx, verify, res, emit); err != nil {
		return nil, err
	}
	if err := startup.checkStockRows(ctx, verify); err != nil {
		return nil, err
	}
	sshCommitted = true

	// 4) Lock silent-upgrade switches and capture original values.
	if opts.LockUpgrade {
		locked, originalSwitches, lockErr := lockUpgradeSwitches(ctx, verify)
		if len(originalSwitches) > 0 {
			res.OriginalSwitches = originalSwitches
		}
		if lockErr != nil {
			Emit(emit, StepSSH, TotalSteps, "锁定静默升级开关失败", safeErr(lockErr), LevelWarn, 82)
		} else {
			res.UpgradeSwitches = locked
			Emit(emit, StepSSH, TotalSteps, "已锁定静默升级开关", fmt.Sprintf("%d 项", len(locked)), LevelInfo, 85)
		}
	}

	// Persist metadata preserving pre-existing ownership & original QDCfg/switch values.
	meta := sshCompanionMeta{
		SchemaVersion:      1,
		CreatedAt:          timestamp(),
		PreExistingSSH:     res.PreExistingDir || res.PreExistingRow,
		PreExistingDir:     res.PreExistingDir,
		PreExistingRow:     res.PreExistingRow,
		OriginalQDUUEnable: startup.originalEnable,
		OriginalSwitches:   cloneStringMap(res.OriginalSwitches),
	}
	if existingMeta != nil {
		meta.PreExistingSSH = existingMeta.PreExistingSSH
		meta.PreExistingDir = existingMeta.PreExistingDir
		meta.PreExistingRow = existingMeta.PreExistingRow
		if existingMeta.OriginalQDUUEnable != "" {
			meta.OriginalQDUUEnable = existingMeta.OriginalQDUUEnable
		}
		if len(existingMeta.OriginalSwitches) > 0 {
			meta.OriginalSwitches = cloneStringMap(existingMeta.OriginalSwitches)
		}
	}
	if localSw := readLocalUpgradeSwitchesFallbackForIdentity(req.WorkDirOrDefault(), host, res.HostKeyFingerprint, profile.ID, liveFirmware(ctx, verify)); len(localSw) > 0 {
		if existingMeta == nil || len(existingMeta.OriginalSwitches) == 0 {
			meta.OriginalSwitches = cloneStringMap(localSw)
		}
	}
	if len(meta.OriginalSwitches) > 0 {
		res.OriginalSwitches = cloneStringMap(meta.OriginalSwitches)
	}
	_ = writeSSHCompanionMetaLite(ctx, verify, host, meta)

	// 5) Close plaintext Telnet only after verified SSH login.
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

	title := "SSH 固化完成"
	if startup.qduu {
		title = "SSH 固化完成（QDCfg 自启）"
	}
	Emit(emit, StepDone, TotalSteps, title,
		fmt.Sprintf("密钥 %s", filepath.Base(keyPath)), LevelDone, 100)
	return res, nil
}

// installDirectFlashELFs stages zteplus.xz on /var/run/zteplus/stage/ (50 MiB
// /var tmpfs, never /tmp), verifies MD5 (and SHA-256 when available), checks
// exact decompressed size via `xzcat | wc -c` against the 2.50 MiB /Plugin
// floor, and decompresses the ELF64 AArch64 binary directly onto /Plugin JFFS2.
func installDirectFlashELFs(
	ctx context.Context,
	tr Transport,
	pf *installPreflightState,
	extraAssetsBytes int64,
	txID string,
	emit ProgressFunc,
) ([]string, []swappedBinary, error) {
	cleanupStage := func() {
		_, _, _, _ = tr.Run(ctx, "rm -rf "+shellQuote(QDUUStageDir))
	}
	if _, errOut, code, err := tr.Run(ctx, "mkdir -p "+shellQuote(QDUUStageDir)); err != nil || code != 0 {
		return nil, nil, fmt.Errorf("workflow: 创建暂存目录 %s 失败（rc=%d）: %s", QDUUStageDir, code, truncate(strings.TrimSpace(errOut), 160))
	}
	defer cleanupStage()

	stageDaemonXZ := QDUUStageDir + "/" + ZteplusXZ
	Emit(emit, StepUpload, TotalSteps, "正在流式上传 zteplus.xz 至内存暂存", QDUUStageDir, LevelInfo, 56)
	if err := tr.UploadBytes(ctx, stageDaemonXZ, pf.daemon, 0o644); err != nil {
		return nil, nil, fmt.Errorf("workflow: 上传 %s 失败: %w", stageDaemonXZ, err)
	}
	if err := verifyStagedXZDigest(ctx, tr, stageDaemonXZ, pf.daemon); err != nil {
		return nil, nil, err
	}

	// Measure exact decompressed ELF byte size without writing to flash or buffering in RAM.
	rawDaemonBytes, err := measureXZDecompressedBytes(ctx, tr, stageDaemonXZ)
	if err != nil {
		return nil, nil, err
	}

	freeNow, dfErr := dfBytes(ctx, tr, PluginRoot)
	if dfErr != nil {
		return nil, nil, fmt.Errorf("workflow: 无法读取 /Plugin 剩余空间: %w", dfErr)
	}
	// Do not borrow space from predicted compression or the previous generation.
	elfEstimate := rawDaemonBytes + 16384
	totalNeed := elfEstimate + extraAssetsBytes
	if freeNow-totalNeed < FlashFloorBytes {
		return nil, nil, fmt.Errorf("%w: /Plugin 实测剩余 %s，保留回滚文件后还需为新程序预留 %s，配套文件预留 %s，距 %s 底线还差 %s",
			ErrFlashFloor, humanBytes(freeNow), humanBytes(elfEstimate), humanBytes(extraAssetsBytes),
			humanBytes(FlashFloorBytes), humanBytes(FlashFloorBytes+totalNeed-freeNow))
	}
	pf.budgetBytes = max(pf.budgetBytes, totalNeed)

	hasSHA256 := false
	if _, _, probeCode, probeErr := tr.Run(ctx, "command -v sha256sum >/dev/null 2>&1"); probeErr == nil && probeCode == 0 {
		hasSHA256 = true
	}
	hasMD5 := false
	if _, _, probeCode, probeErr := tr.Run(ctx, "command -v md5sum >/dev/null 2>&1"); probeErr == nil && probeCode == 0 {
		hasMD5 = true
	}

	var (
		uploaded []string
		swapped  []swappedBinary
	)
	daemonSB, err := backupDirectELFPair(ctx, tr, QDUUZteplusELF, txID)
	if err != nil {
		return nil, nil, err
	}
	swapped = append(swapped, daemonSB)
	daemonFiles, err := extractDirectELF(ctx, tr, stageDaemonXZ, QDUUZteplusELF, hasSHA256, hasMD5)
	if err != nil {
		return uploaded, swapped, err
	}
	uploaded = append(uploaded, daemonFiles...)

	// When ROM lacks sha256sum, verify the staged .xz archive cryptographically
	// using the newly extracted zteplus --sha256 helper before deleting it.
	if !hasSHA256 {
		if err := verifyFileWithZteplusSHA256(ctx, tr, stageDaemonXZ, AssetDigest(pf.daemon)); err != nil {
			return uploaded, swapped, err
		}
	}
	_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(stageDaemonXZ))

	// Real post-extraction JFFS2 free-space verification (fail-closed if df fails
	// or actual flash free space dropped below the 2.50 MiB floor).
	postFree, postErr := dfBytes(ctx, tr, PluginRoot)
	if postErr != nil {
		return uploaded, swapped, fmt.Errorf("workflow: Direct-ELF 写入后无法读取 /Plugin 剩余空间: %w", postErr)
	}
	if postFree-extraAssetsBytes < FlashFloorBytes {
		return uploaded, swapped, fmt.Errorf("%w: Direct-ELF 写入后 /Plugin 实测剩余 %s，配套文件仍需预留 %s，无法保留 %s 安全底线，已中止安装",
			ErrFlashFloor, humanBytes(postFree), humanBytes(extraAssetsBytes), humanBytes(FlashFloorBytes))
	}
	return uploaded, swapped, nil
}

// backupDirectELFPair creates JFFS2 zero-extra-flash hard-link backups
// (.install-bak-<txID>) for an existing Direct-ELF binary and its .sha256/.md5
// sidecars before replacement. Never overwrite an unprotected generation.
func backupDirectELFPair(ctx context.Context, tr Transport, targetPath, txID string) (swappedBinary, error) {
	targetSHA := targetPath + ".sha256"
	targetMD5 := targetPath + ".md5"
	sb := swappedBinary{
		targetXZ:  targetPath,
		targetSHA: targetSHA,
		targetMD5: targetMD5,
		bakXZ:     targetPath + ".install-bak-" + txID,
		bakSHA:    targetSHA + ".install-bak-" + txID,
		bakMD5:    targetMD5 + ".install-bak-" + txID,
	}
	cmd := fmt.Sprintf(
		`p=%s; s=%s; m=%s; bp=%s; bs=%s; bm=%s; rm -f "$bp" "$bs" "$bm" || exit 1; `+
			`ep=0; es=0; em=0; `+
			`if [ -f "$p" ]; then ep=1; ln -f "$p" "$bp" 2>/dev/null || exit 1; fi; `+
			`if [ -f "$s" ]; then es=1; ln -f "$s" "$bs" 2>/dev/null || exit 1; fi; `+
			`if [ -f "$m" ]; then em=1; ln -f "$m" "$bm" 2>/dev/null || exit 1; fi; `+
			`echo "$ep $es $em"`,
		shellQuote(targetPath), shellQuote(targetSHA), shellQuote(targetMD5),
		shellQuote(sb.bakXZ), shellQuote(sb.bakSHA), shellQuote(sb.bakMD5),
	)
	out, _, code, err := tr.Run(ctx, cmd)
	fields := strings.Fields(lastNonEmptyLineLite(out))
	valid := len(fields) == 3
	for _, field := range fields {
		valid = valid && (field == "0" || field == "1")
	}
	if err != nil || code != 0 || !valid {
		cleanupInstallBackups(ctx, tr, []swappedBinary{sb}, nil)
		return swappedBinary{}, fmt.Errorf("workflow: 无法核实 Direct-ELF 回滚备份，已停止替换（rc=%d）", code)
	}
	sb.existedBefore, sb.shaExistedBefore, sb.md5ExistedBefore = fields[0] == "1", fields[1] == "1", fields[2] == "1"
	return sb, nil
}

func verifyStagedXZDigest(ctx context.Context, tr Transport, stagedPath string, data []byte) error {
	if err := verifyRemotePayloadQDUU(ctx, tr, stagedPath, data); err != nil {
		return err
	}
	if _, _, probeCode, probeErr := tr.Run(ctx, "command -v sha256sum >/dev/null 2>&1"); probeErr == nil && probeCode == 0 {
		wantSHA := AssetDigest(data)
		out, _, code, err := tr.Run(ctx, "sha256sum "+shellQuote(stagedPath)+" 2>/dev/null")
		if err != nil || code != 0 {
			return fmt.Errorf("workflow: 校验暂存包 %s SHA-256 失败", stagedPath)
		}
		fields := strings.Fields(lastNonEmptyLineLite(out))
		if len(fields) == 0 || !strings.EqualFold(fields[0], wantSHA) {
			return fmt.Errorf("workflow: 暂存包 %s SHA-256 校验不匹配", stagedPath)
		}
	}
	return nil
}

func verifyFileWithZteplusSHA256(ctx context.Context, tr Transport, remotePath, wantSHA string) error {
	out, _, code, err := tr.Run(ctx, shellQuote(QDUUZteplusELF)+" --sha256 "+shellQuote(remotePath)+" 2>/dev/null")
	if err != nil || code != 0 {
		return fmt.Errorf("workflow: 使用 zteplus --sha256 校验 %s 失败（rc=%d）", remotePath, code)
	}
	fields := strings.Fields(lastNonEmptyLineLite(out))
	if len(fields) == 0 || !strings.EqualFold(fields[0], wantSHA) {
		got := ""
		if len(fields) > 0 {
			got = truncate(fields[0], 12)
		}
		return fmt.Errorf("workflow: 暂存包 %s SHA-256 校验不匹配（got %s, want %s）", remotePath, got, truncate(wantSHA, 12))
	}
	return nil
}

func measureXZDecompressedBytes(ctx context.Context, tr Transport, stagedXZ string) (int64, error) {
	out, errOut, code, err := tr.Run(ctx, fmt.Sprintf("xzcat %s | wc -c", shellQuote(stagedXZ)))
	if err != nil {
		return 0, fmt.Errorf("workflow: 估算 %s 解压后体积失败: %w", stagedXZ, err)
	}
	if code != 0 {
		return 0, fmt.Errorf("workflow: 估算 %s 解压后体积失败（rc=%d）: %s", stagedXZ, code, truncate(strings.TrimSpace(errOut), 160))
	}
	fields := strings.Fields(lastNonEmptyLineLite(out))
	if len(fields) == 0 {
		return 0, fmt.Errorf("workflow: %s 解压后体积输出为空", stagedXZ)
	}
	n, convErr := strconv.ParseInt(fields[0], 10, 64)
	if convErr != nil || n <= 0 {
		return 0, fmt.Errorf("workflow: %s 解压后体积非法: %q", stagedXZ, fields[0])
	}
	return n, nil
}

func extractDirectELF(ctx context.Context, tr Transport, stagedXZ, targetPath string, hasSHA256, hasMD5 bool) ([]string, error) {
	tmpPath := targetPath + ".new"
	baseName := path.Base(targetPath)
	if _, errOut, code, err := tr.Run(ctx, fmt.Sprintf("xzcat %s > %s", shellQuote(stagedXZ), shellQuote(tmpPath))); err != nil || code != 0 {
		_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(tmpPath))
		return nil, fmt.Errorf("workflow: Direct-ELF 解压 %s 失败（rc=%d）: %s", targetPath, code, truncate(strings.TrimSpace(errOut), 160))
	}
	if err := verifyRemoteARM64ELF(ctx, tr, tmpPath); err != nil {
		_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(tmpPath))
		return nil, err
	}
	if _, errOut, code, err := tr.Run(ctx, fmt.Sprintf("chmod 0755 %s && mv -f %s %s && sync",
		shellQuote(tmpPath), shellQuote(tmpPath), shellQuote(targetPath))); err != nil || code != 0 {
		_, _, _, _ = tr.Run(ctx, "rm -f "+shellQuote(tmpPath))
		return nil, fmt.Errorf("workflow: 原子写入 %s 失败（rc=%d）: %s", targetPath, code, truncate(strings.TrimSpace(errOut), 160))
	}

	written := []string{targetPath}
	// Write .md5 sidecar when ROM BusyBox provides md5sum (optional on SR7011
	// BusyBox v1.17.2 which omits all hash applets).
	if hasMD5 {
		if md5Out, _, md5Code, md5Err := tr.Run(ctx, "md5sum "+shellQuote(targetPath)+" 2>/dev/null"); md5Err == nil && md5Code == 0 {
			if md5Fields := strings.Fields(lastNonEmptyLineLite(md5Out)); len(md5Fields) > 0 {
				md5Sidecar := targetPath + ".md5"
				if err := tr.UploadBytes(ctx, md5Sidecar, []byte(strings.ToLower(md5Fields[0])+"  "+baseName+"\n"), 0o644); err == nil {
					written = append(written, md5Sidecar)
				}
			}
		}
	}

	// Always write .sha256 sidecar: use ROM sha256sum when available, otherwise
	// the newly installed zteplus binary's built-in `--sha256` stdlib helper.
	var shaCmd string
	if hasSHA256 {
		shaCmd = "sha256sum " + shellQuote(targetPath) + " 2>/dev/null"
	} else {
		shaCmd = shellQuote(QDUUZteplusELF) + " --sha256 " + shellQuote(targetPath) + " 2>/dev/null"
	}
	shaOut, errOut, shaCode, shaErr := tr.Run(ctx, shaCmd)
	if shaErr != nil || shaCode != 0 {
		return written, fmt.Errorf("workflow: 计算 %s SHA-256 失败（rc=%d）: %s", targetPath, shaCode, truncate(strings.TrimSpace(errOut), 160))
	}
	shaFields := strings.Fields(lastNonEmptyLineLite(shaOut))
	if len(shaFields) == 0 || !isValidSHA256Hex(shaFields[0]) {
		return written, fmt.Errorf("workflow: %s SHA-256 输出无效", targetPath)
	}
	shaSidecar := targetPath + ".sha256"
	if err := tr.UploadBytes(ctx, shaSidecar, []byte(strings.ToLower(shaFields[0])+"  "+baseName+"\n"), 0o644); err != nil {
		return written, fmt.Errorf("workflow: 写入 %s 失败: %w", shaSidecar, err)
	}
	written = append(written, shaSidecar)

	return written, nil
}

// probeQDUUBridgeMode inspects WANCIP/WANCPPP (matching stock libcfapi.so
// IsBridgeMode) and active MultiAPCfg to detect AP/bridge/Slave mode, where
// stock uuplugind skips boot autostart. Note that on SR7011 factory routed
// defaults, MultiAPCfg has Enable=0 and Mode=2 (Auto), which is routed mode
// and must not trigger a false-positive warning.
func probeQDUUBridgeMode(ctx context.Context, tr Transport) (bool, string) {
	bridge := ""
	routedWAN := false
	for _, tbl := range []string{"WANCIP", "WANCPPP", "WANC"} {
		if ctx.Err() != nil {
			return false, "unknown"
		}
		out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p "+tbl+" 2>/dev/null")
		if err != nil {
			return false, "unknown"
		}
		if code != 0 {
			continue
		}
		detail, routed := classifyWANC(tbl, out)
		if routed {
			routedWAN = true
			break
		}
		if bridge == "" {
			bridge = detail
		}
	}
	if !routedWAN && bridge != "" {
		return true, bridge
	}
	if ctx.Err() != nil {
		return false, "unknown"
	}
	if out, _, code, err := tr.Run(ctx, "sendcmd 1 DB p MultiAPCfg 2>/dev/null"); err == nil && code == 0 && strings.TrimSpace(out) != "" {
		fields := parseDMFields(out)
		enable := strings.TrimSpace(fields["Enable"])
		mode := strings.TrimSpace(fields["Mode"])
		low := strings.ToLower(mode)
		if enable != "0" && (low == "slave" || low == "agent" || low == "ap" || low == "bridge" ||
			strings.Contains(low, "bridge") || strings.Contains(low, "slave")) {
			return true, "MultiAPCfg.Mode=" + mode
		}
	}
	if routedWAN {
		return false, "routed"
	}
	return false, ""
}

func classifyWANC(table, out string) (string, bool) {
	if !strings.Contains(out, "<Row") {
		return "", false
	}
	hasRouted := false
	bridgeDetail := ""
	for _, segment := range strings.Split(out, "<Row") {
		if !strings.Contains(segment, "<DM") {
			continue
		}
		fields := parseDMFields(segment)
		if fields["Enable"] == "0" {
			continue
		}
		wancName := strings.TrimSpace(fields["WANCName"])
		connType := strings.TrimSpace(fields["ConnType"])
		workMode := strings.TrimSpace(fields["WorkMode"])
		mode := strings.TrimSpace(fields["Mode"])
		lowName := strings.ToLower(wancName)
		lowConn := strings.ToLower(connType)
		lowWork := strings.ToLower(workMode)
		lowMode := strings.ToLower(mode)
		if table == "WANCPPP" || strings.Contains(lowName, "pppoe") || strings.Contains(lowName, "dhcp") || strings.Contains(lowName, "static") ||
			strings.Contains(lowConn, "routed") || strings.Contains(lowConn, "pppoe") || strings.Contains(lowConn, "dhcp") || strings.Contains(lowConn, "static") {
			hasRouted = true
			continue
		}
		switch {
		case strings.Contains(lowName, "bridge") || lowName == "ap":
			if bridgeDetail == "" {
				bridgeDetail = table + ".WANCName=" + wancName
			}
		case strings.Contains(lowConn, "bridge") || lowConn == "ap":
			if bridgeDetail == "" {
				bridgeDetail = table + ".ConnType=" + connType
			}
		case strings.Contains(lowWork, "bridge") || lowWork == "ap":
			if bridgeDetail == "" {
				bridgeDetail = table + ".WorkMode=" + workMode
			}
		case strings.Contains(lowMode, "bridge") || lowMode == "ap":
			if bridgeDetail == "" {
				bridgeDetail = table + ".Mode=" + mode
			}
		}
	}
	return bridgeDetail, hasRouted
}

func collectQDUUSSHFacts(ctx context.Context, tr Transport, res *InspectResult) {
	addFact := func(name, value string, ok bool, note string) {
		res.Facts = append(res.Facts, SSHFact{Name: name, Value: value, OK: ok, Note: note})
	}
	if val, err := readQDUUEnable(ctx, tr); err == nil {
		addFact("QDCfg 自启", QDUUEnableField+"="+val, val == "1", "")
	} else {
		addFact("QDCfg 自启", "读取失败", false, safeErr(err))
	}
	st, err := probeQDUUHookStatus(ctx, tr)
	if err != nil {
		addFact("UU 自启钩子", "读取失败", false, safeErr(err))
	} else if st.pluginIsDir {
		addFact("UU 自启钩子", "异常目录（只读保护）", false, QDUUPluginPath)
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到 %s 是目录而非可执行文件；为避免损坏系统，工具箱不会修改或删除它", QDUUPluginPath))
	} else if st.pluginState == "foreign" {
		res.StockUUDetected = true
		addFact("UU 自启钩子", "发现非 ZTEPlus 原厂二进制（只读保护）", false, QDUUPluginPath)
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到非 ZTEPlus 的原厂 %s（BE3600 Pro 依赖 uuplugind 自启 SSH/ZTEPlus）；请先在路由器原厂后台关闭/卸载网易 UU 加速器，或在工具箱勾选「与原厂 UU 加速器链式共存（Beta）」", QDUUPluginPath))
	} else if st.pluginState == "zteplus" && st.stockBinExists && st.hookIsChain {
		res.StockUUChained = true
		addFact("UU 自启钩子", "zteplus (chain-uu)", true, "已开启 Beta 链式共存：启动 SSH/ZTEPlus 后继续拉起已备份的原厂 UU 加速器，彻底还原时自动原样恢复")
	} else if st.pluginState == "zteplus" && st.stockBinExists && !st.hookIsChain {
		addFact("UU 自启钩子", "zteplus (需修复链式钩子)", false, QDUUStockBackupPath)
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到已备份的原厂 UU（%s），但当前 %s 为未链式拉起版本；重新执行修复安装或固化 SSH 即可升级为 V2 链式钩子", QDUUStockBackupPath, QDUUPluginPath))
	} else if st.pluginState == "absent" && st.confState != "absent" {
		res.StockUUDetected = true
		addFact("UU 自启钩子", "发现残留原厂 uu.conf（只读保护）", false, QDUUConfPath)
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到 %s 但未见 ZTEPlus 钩子（可能属于原厂网易 UU 加速器）；请先在路由器原厂后台关闭/卸载网易 UU 加速器，或在工具箱勾选「与原厂 UU 加速器链式共存（Beta）」", QDUUConfPath))
	} else if st.pluginState == "zteplus" && st.confState != "absent" && !st.confIsOurs {
		res.StockUUDetected = true
		addFact("UU 自启钩子", "发现非 ZTEPlus 的 uu.conf（只读保护）", false, QDUUConfPath)
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到非 ZTEPlus 的 %s；请先在路由器原厂后台关闭/卸载网易 UU 加速器，或在工具箱勾选「与原厂 UU 加速器链式共存（Beta）」", QDUUConfPath))
	} else {
		addFact("UU 自启钩子", st.pluginState, true, QDUUPluginPath)
	}
	if isBridge, detail := probeQDUUBridgeMode(ctx, tr); isBridge {
		addFact("运行模式", "AP/桥接/Slave（"+detail+"）", false, "uuplugind 在桥接模式下会跳过开机自启")
		res.Warnings = append(res.Warnings, fmt.Sprintf("检测到当前处于 AP/桥接/Slave 模式（%s）：原厂 uuplugind 在该模式下会跳过开机自启，冷重启后 SSH 与 ZTEPlus 不会自动拉起，建议切回路由模式", detail))
	}
	if out, _, code, err := tr.Run(ctx, "test -x "+shellQuote(QDUUZteplusELF)+" && echo direct || echo no"); err == nil && code == 0 && strings.TrimSpace(lastNonEmptyLineLite(out)) == "direct" {
		res.ZTEPlus.Installed = true
		addFact("安装形态", "Direct-ELF（/Plugin JFFS2 直跑）", true, QDUUZteplusELF)
	}
	if out, _, code, err := tr.Run(ctx, "ps 2>/dev/null | grep -E 'zteplus|dropbear' | grep -v grep"); err == nil && code == 0 {
		addFact("相关进程", strconv.Itoa(len(nonEmptyLines(out))), true, "")
	}
}
