package workflow

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
)

// The router-side lifecycle scripts are embedded verbatim so the desktop tool is
// a single self-contained binary. They are byte-identical copies of
// src/zteplus/scripts/init.sh and src/zteplus/scripts/zteplus-watchdog-cleanup.sh;
// TestAssetsMatchRouterScripts enforces that parity.

//go:embed assets/init.sh
var initScript []byte

//go:embed assets/zteplus-watchdog-cleanup.sh
var watchdogScript []byte

//go:embed assets/ca-certificates.crt
var caCertBundle []byte

//go:embed assets/dropbear.gz
var dropbearGZ []byte

//go:embed assets/dropbear-arm5.xz
var dropbearARM5XZ []byte

//go:embed assets/dropbear-arm64.xz
var dropbearARM64XZ []byte

const dropbearARM64XZSHA256 = "eb18b4da9f55672bb9e20d4ed2fbaa9a8bd2de84c208d553ce30ab8ac0421716"

// InitScript returns the embedded /Plugin/apps/zteplus/init.sh contents.
func InitScript() []byte { return append([]byte(nil), initScript...) }

// WatchdogScript returns the embedded zteplus-watchdog-cleanup.sh contents.
func WatchdogScript() []byte { return append([]byte(nil), watchdogScript...) }

// CACertBundle returns the Mozilla root CA bundle deployed to
// /Plugin/zteplus/config/ca-certificates.crt (stock BE5100 has no /etc/ssl).
func CACertBundle() []byte { return append([]byte(nil), caCertBundle...) }

// EmbeddedDropbear decompresses the built-in MIT Dropbear 2026.94 ARM ELF
// binary, verifies the ELF magic header, and ensures the uid-0 authorized_keys
// directory is patched to /Plugin/ssh32/dbd for BE5100.
func EmbeddedDropbear() ([]byte, error) {
	if len(dropbearGZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear 资产为空")
	}
	gz, err := gzip.NewReader(bytes.NewReader(dropbearGZ))
	if err != nil {
		return nil, fmt.Errorf("workflow: 无法解压内置 dropbear: %w", err)
	}
	defer func() { _ = gz.Close() }()

	raw, err := io.ReadAll(io.LimitReader(gz, maxDropbearBinaryBytes+1))
	if err != nil {
		return nil, fmt.Errorf("workflow: 读取内置 dropbear 失败: %w", err)
	}
	if int64(len(raw)) > maxDropbearBinaryBytes {
		return nil, fmt.Errorf("workflow: 内置 dropbear 超过大小限制")
	}
	if !isELF(raw) {
		return nil, fmt.Errorf("workflow: 内置 dropbear 不是有效的 ELF 可执行文件")
	}
	return patchDropbearAuthKeysDir(raw), nil
}

// EmbeddedDropbearARM5XZ returns a copy of the built-in static ELF32 ARMv5
// soft-float Dropbear 2026.94 XZ stream (used by ZTEPlus-Lite on legacy
// routers such as ZXHN E2631).
func EmbeddedDropbearARM5XZ() ([]byte, error) {
	if len(dropbearARM5XZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm5.xz 资产为空")
	}
	if len(dropbearARM5XZ) < 6 ||
		dropbearARM5XZ[0] != 0xfd || dropbearARM5XZ[1] != 0x37 || dropbearARM5XZ[2] != 0x7a ||
		dropbearARM5XZ[3] != 0x58 || dropbearARM5XZ[4] != 0x5a || dropbearARM5XZ[5] != 0x00 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm5.xz 不是有效的 XZ 文件")
	}
	return append([]byte(nil), dropbearARM5XZ...), nil
}

// EmbeddedDropbearARM64XZ returns a verified copy of the built-in static
// ELF64 aarch64-linux-musl Dropbear XZ stream (used by ZXSLC SR7011 / BE3600 Pro).
func EmbeddedDropbearARM64XZ() ([]byte, error) {
	if len(dropbearARM64XZ) == 0 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 资产为空")
	}
	if len(dropbearARM64XZ) < 12 ||
		dropbearARM64XZ[0] != 0xfd || dropbearARM64XZ[1] != 0x37 || dropbearARM64XZ[2] != 0x7a ||
		dropbearARM64XZ[3] != 0x58 || dropbearARM64XZ[4] != 0x5a || dropbearARM64XZ[5] != 0x00 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 不是有效的 XZ 文件")
	}
	if dropbearARM64XZ[7] != 0x01 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz 不是 CRC32 校验的 XZ 流（header byte 7=0x01）")
	}
	if got := AssetDigest(dropbearARM64XZ); got != dropbearARM64XZSHA256 {
		return nil, fmt.Errorf("workflow: 内置 dropbear-arm64.xz SHA-256 校验不匹配（got %s）", got)
	}
	return append([]byte(nil), dropbearARM64XZ...), nil
}

// AssetDigest returns the hex SHA-256 of an embedded asset.
func AssetDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// controlFile is the PluginInfo control descriptor for a package.
func controlFile(pluginID, version, vendor string) []byte {
	return []byte(fmt.Sprintf(
		"Package: %s\nVersion: %s\nVendor: %s\nArchitecture: all\nStartMode: 1\n"+
			"StartCMD: /apps/apps/%s/start.sh\nStopCMD: /apps/apps/%s/stop.sh\n",
		pluginID, version, vendor, pluginID, pluginID))
}

// startWrapper is the PluginInfo autostart wrapper.
//
// Red line: it must only exec the real script in the host mount namespace
// (StartMode=1); it never contains a self-execing loop.
func startWrapper(pluginID string) []byte {
	switch pluginID {
	case "ssh32":
		return []byte("#!/bin/sh\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"exec /bin/sh /Plugin/ssh32/start.sh\n")
	default:
		return []byte("#!/bin/sh\n" +
			"# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"APP_DIR=/Plugin/apps/zteplus\n" +
			"[ -d /var/log ] || mkdir -p /var/log\n" +
			"echo \"[$(date)] zteplus-wrapper: invoked pid=$$ ppid=$PPID " +
			"mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)\" >> /var/log/zteplus-boot.log\n" +
			"exec /bin/sh \"$APP_DIR/init.sh\"\n")
	}
}

// stopWrapper is the PluginInfo stop wrapper.
func stopWrapper(pluginID string) []byte {
	if pluginID == "ssh32" {
		return []byte("#!/bin/sh\n" +
			"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
			"exec /bin/sh /Plugin/ssh32/stop.sh\n")
	}
	return []byte("#!/bin/sh\n" +
		"# 4B8 PluginInfo stop wrapper for /Plugin/apps/zteplus\n" +
		"export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n" +
		"APP_DIR=/Plugin/apps/zteplus\n" +
		"BUSYBOX=/lxc/lxclower/bin/busybox\n" +
		"if [ -x \"$APP_DIR/zteplus-watchdog-cleanup.sh\" ]; then\n" +
		"  /bin/sh \"$APP_DIR/zteplus-watchdog-cleanup.sh\"\n" +
		"fi\n" +
		"\"$BUSYBOX\" pkill -f '/var/run/zteplus/bin/zteplus' 2>/dev/null || true\n" +
		"exit 0\n")
}

// ssh32StartScript is the dropbear runtime launcher, matching deploy/ssh32/start.sh.
//
// It creates a private devpts (the factory /dev is on the read-only rootfs) and
// starts key-only dropbear on the LAN address.
const ssh32StartScript = `#!/bin/sh
# ZTE CSP (BE5100 / BE7200 Pro+) SSH bootstrap: private devpts + key-only dropbear on the LAN address.
# Idempotent; safe to run repeatedly. Logs to /var/log/ssh-boot.log.

BASE=/Plugin/ssh32
LOG=/var/log/ssh-boot.log
PIDFILE=/var/run/dropbear.pid

[ -d /var/log ] || mkdir -p /var/log

running() {
    if [ -r "$PIDFILE" ]; then
        pid=$(cat "$PIDFILE" 2>/dev/null)
        case "$pid" in
            ''|*[!0-9]*) ;;
            *) [ -d "/proc/$pid" ] && return 0 ;;
        esac
    fi
    [ -n "$(pgrep -f "$BASE/dropbear" 2>/dev/null)" ] && return 0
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
    echo "[$(date)] ssh-boot: begin"

    # The factory /dev lives on the read-only rootfs and contains static ZTE
    # kernel device nodes (e.g. /dev/boardcfg for LED ioctls, /dev/switch_dev
    # for WAN/LAN link status) that devtmpfs does not auto-create. Pre-populate
    # the singleton devtmpfs superblock before mounting it onto /dev so stock
    # daemons never see missing device nodes.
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
        echo "devpts: ptmx=$(ls /dev/pts 2>/dev/null | wc -l) entries"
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

    chmod 700 "$BASE/dbd" 2>/dev/null
    chmod 600 "$BASE/dbd/authorized_keys" 2>/dev/null
    if [ ! -s "$BASE/host_ed25519" ]; then
        [ -e "$BASE/dropbearkey" ] || ln -sf dropbear "$BASE/dropbearkey"
        LD_LIBRARY_PATH=/kmodule/lib:/lib /lib/ld-linux.so.3 --library-path /kmodule/lib:/lib \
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
        HOME=/root LD_LIBRARY_PATH=/kmodule/lib:/lib setsid \
            /lib/ld-linux.so.3 --library-path /kmodule/lib:/lib \
            "$BASE/dropbear" -r "$BASE/host_ed25519" \
            -D "$BASE/dbd" \
            -p "$LANIP:22" -p 127.0.0.1:22 -s -P "$PIDFILE" \
            >>"$LOG" 2>&1 &
        echo "dropbear: start requested on $LANIP:22 (pid $!)"
    fi
} >>"$LOG" 2>&1
`

// ssh32StopScript is the dropbear runtime stopper, matching deploy/ssh32/stop.sh.
const ssh32StopScript = `#!/bin/sh
# Stop the SSH service started by start.sh and optionally undo the /dev mounts.

BASE=/Plugin/ssh32

for pid in $(pgrep -f "$BASE/dropbear" 2>/dev/null); do
    kill "$pid" 2>/dev/null
done
sleep 1
for pid in $(pgrep -f "$BASE/dropbear" 2>/dev/null); do
    kill -9 "$pid" 2>/dev/null
done
rm -f /var/run/dropbear.pid
echo "dropbear stopped"

if [ "$1" = "--restore-dev" ]; then
    umount /dev/pts 2>/dev/null && echo "devpts unmounted"
    umount /dev 2>/dev/null && echo "devtmpfs unmounted (a reboot also restores the factory /dev)"
fi
`

// starterAdsTxt keeps config.json's adblock list readable before the user
// imports a real list.
const starterAdsTxt = `# zteplus starter adblock list
# One domain per line; wildcard host files are also supported.
# Replace this file with a real list (for example from a rules provider).
`
