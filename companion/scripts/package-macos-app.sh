#!/usr/bin/env bash
# Package a cross-compiled macOS zteplus-tool binary into a clean folder zip
# containing a double-clickable ".command" launcher, the bare binary, and a
# concise Chinese tutorial (使用说明.txt).
#
# Why a launcher folder instead of an unsigned .app bundle:
#   Unsigned/unnotarized .app bundles downloaded via browsers or chat apps
#   trigger macOS Gatekeeper's harsh "app is damaged and can't be opened"
#   dialog. Shipping a ".command" launcher + bare binary avoids the broken-.app
#   trap, never strips download quarantine automatically, keeps lifecycle
#   management transparent (close Terminal to stop the local server), and still
#   preserves direct CLI/MCP usage.
#
# Usage:
#   companion/scripts/package-macos-app.sh <binary-path> <output-zip> <version> <arch>
#
# Example:
#   companion/scripts/package-macos-app.sh \
#     /tmp/zteplus-tool-darwin-arm64 \
#     dist/ZTEPlus-Tool-darwin-arm64.zip \
#     1.0.0 \
#     arm64

set -euo pipefail

usage() {
  echo "Usage: $0 <binary-path> <output-zip> <version> <arch>" >&2
  exit 1
}

if [ "$#" -ne 4 ]; then
  usage
fi

BINARY_PATH="$1"
OUTPUT_ZIP="$2"
RAW_VERSION="$3"
ARCH="$4"

if [ ! -f "$BINARY_PATH" ]; then
  echo "ERROR: binary not found: $BINARY_PATH" >&2
  exit 1
fi

if [ ! -s "$BINARY_PATH" ]; then
  echo "ERROR: binary is empty: $BINARY_PATH" >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "ERROR: required command not found: python3" >&2
  exit 1
fi

CLEAN_VERSION="${RAW_VERSION#v}"
if [ -z "$CLEAN_VERSION" ]; then
  CLEAN_VERSION="unknown"
fi

case "$ARCH" in
  arm64)
    ARCH_LABEL="Apple Silicon (M1–M4 / arm64)"
    ;;
  amd64|x86_64)
    ARCH_LABEL="Intel (x86_64 / amd64)"
    ;;
  *)
    echo "ERROR: unsupported macOS arch '$ARCH' (expected arm64 or amd64)" >&2
    exit 1
    ;;
esac

# Resolve absolute paths before changing directory.
BINARY_DIR="$(cd "$(dirname "$BINARY_PATH")" && pwd)"
BINARY_ABS="${BINARY_DIR}/$(basename "$BINARY_PATH")"

OUT_DIR_RAW="$(dirname "$OUTPUT_ZIP")"
mkdir -p "$OUT_DIR_RAW"
OUT_DIR_ABS="$(cd "$OUT_DIR_RAW" && pwd)"
OUT_ZIP_ABS="${OUT_DIR_ABS}/$(basename "$OUTPUT_ZIP")"

STAGE_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$STAGE_DIR"
}
trap cleanup EXIT

BUNDLE_DIR_NAME="ZTEPlus-Tool-macOS"
BUNDLE_DIR="${STAGE_DIR}/${BUNDLE_DIR_NAME}"
LAUNCHER_NAME="启动 ZTEPlus 工具箱.command"
README_NAME="使用说明.txt"
BIN_NAME="zteplus-tool"

mkdir -p "$BUNDLE_DIR"

# Install binary with explicit executable permissions (0755).
cp "$BINARY_ABS" "${BUNDLE_DIR}/${BIN_NAME}"
chmod 0755 "${BUNDLE_DIR}/${BIN_NAME}"

# Create double-clickable macOS Terminal launcher.
cat >"${BUNDLE_DIR}/${LAUNCHER_NAME}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
BIN="${DIR}/zteplus-tool"

if [ ! -f "$BIN" ]; then
  echo "错误：未找到同目录下的 zteplus-tool 程序，请确认已完整解压整个文件夹。"
  echo "按回车键关闭窗口..."
  read -r _
  exit 1
fi

chmod 0755 "$BIN" 2>/dev/null || true

echo "============================================================"
echo "  ZTEPlus 工具箱 (macOS)"
echo "  即将启动本机服务并自动打开图形向导界面（仅监听 127.0.0.1）"
echo "  使用完毕后，直接关闭本终端窗口或按 Ctrl+C 即可安全退出"
echo "============================================================"
echo ""

exec "$BIN" "$@"
EOF
chmod 0755 "${BUNDLE_DIR}/${LAUNCHER_NAME}"
bash -n "${BUNDLE_DIR}/${LAUNCHER_NAME}"

# Create concise Chinese tutorial right next to the launcher.
cat >"${BUNDLE_DIR}/${README_NAME}" <<EOF
ZTEPlus 工具箱 ${CLEAN_VERSION}（macOS — ${ARCH_LABEL}）
============================================================
系统要求：macOS 12 (Monterey) 及以上（含 macOS 13–15 / 26 / 27）
适用路由器：中兴巡天 BE5100（ZXSLC SR7100，固件 V1.0.0.4B8.8000+）、巡天 BE5100 Pro+（ZXSLC SR7110，固件 V1.0.0.4B8.8000+）、晴天 BE5100 Pro+（ZXSLC SR7115，共享底板 E3710P，固件 V1.0.0.4B8.8000+）、问天 BE6800 Pro+（ZXSLC SR7310，固件 V1.0.0.4B8.8000+）、问天 BE7200 Pro+（ZXSLC SR7410，固件 V1.0.0.7B4.8000+）、中兴星云 MAX（ZXSLC SR1010，固件 V1.0.0.2B7.8000+）、巡天 AX3000（ZXHN E2631，固件 V1.0.0.7B6.8000 / V1.0.0.8B8.8000，ZTEPlus-Lite (Beta)）、巡天 AX3000（ZXHN E2633，固件 V1.0.9+，ZTEPlus-Lite (Beta)）、巡天 AX3000 Pro+（ZXSLC SR6110，固件 V1.0.0.5B7.8000+，ZTEPlus-Lite ARM64 Beta）、巡天 BE3600 Pro（ZXSLC SR7011，固件 V1.0.0.2B4.8000+，Tier 2 紧凑档 · 256M）、巡天青春版 AX1500（ZXSLC SR6001_T，固件 V1.0.0.4B3.8000+，Tier 1 仅基础工具箱）、中兴巡天 AX3000T（ZXHN E2631_T，固件 V1.0.0.8B6.8000+，Tier 1 仅基础工具箱），以及中兴 AX5400 Pro+（ZXSLC SR6211，固件 V1.0.0.7B6.8000+，ZTEPlus-Lite ARM64 Beta）等
问天 BE7200 Max（ZXSLC SR7420，实测固件 V1.0.0.2B4.8000）请选择自动识别或 sr7420，勿选 BE7200 Pro+。
项目主页：https://github.com/MiohalationM/zteplus

一、如何启动（建议先核验 SHA-256 摘要）
------------------------------------------------------------
0. 校验下载完整性（强烈建议）：
   打开「终端（Terminal）」，进入存放下载的 ZIP 压缩包的目录，执行
     shasum -a 256 "${OUT_ZIP_ABS##*/}"
   对照同一发布页 SHA256SUMS.txt 中该 ZIP 文件的摘要。摘要一致后再启动工具箱。

方式 1：双击启动
  直接双击同目录下的「启动 ZTEPlus 工具箱.command」。
  • 未签名/未公证构建在通过浏览器或聊天软件下载后，macOS Gatekeeper 可能会提示
    「Apple 无法验证……是否包含恶意软件」：
    1) 点击弹窗中的「完成」（或「好」）；
    2) 打开「系统设置 → 隐私与安全性」，确认来源可信且已核验 SHA-256 后，
       对对应项点击「仍要打开」并输入开机密码确认一次；
    3) 正式公证版无需上述手动放行。工具箱启动脚本不会自动清除下载隔离属性。

方式 2：终端直接运行
  打开「终端（Terminal）」，进入解压后的本文件夹后执行：
    ./zteplus-tool
  如在核验 SHA-256 无误后仍被隔离属性拦截，可仅对单个可执行文件手动解除隔离：
    xattr -d com.apple.quarantine ./zteplus-tool

二、使用与退出
------------------------------------------------------------
1. 启动后工具箱仅监听本机回环地址 127.0.0.1:<随机端口>（一次性会话令牌），
   并优先通过 Chrome / Edge 独立窗口或 Safari 自动打开图形向导。
2. 如 macOS 弹出「允许访问本地网络上的设备」，请点击「允许」，
   否则无法连接路由器地址（默认 192.168.5.1）。
3. 将 Mac 连上目标路由器的有线 LAN 口或 Wi-Fi，在页面中输入路由器地址与
   原厂管理密码即可自动完成体检与原厂 config.bin 冷备，再按需选择：
   • 仅开启永久公钥 SSH + 关闭 4 项原厂静默升级（不装 ZTEPlus 面板）；
   • 一键安装完整 ZTEPlus Web 控制台（支持在线加速获取并强制 Ed25519 验签，
     也支持选择本地 zteplus.xz 离线安装；E2631 / SR6110 等 lite_beta 机型自动部署 ZTEPlus-Lite 轻量面板）；
   • 两档还原原厂（标准卸载保留 SSH / 彻底恢复原厂，操作前自动预检步骤）。
4. 使用完成后，直接关闭弹出的终端窗口（或按 Ctrl+C）即可停止本机服务，
   不会在后台残留进程。

三、本机备份与密钥保存位置（删除本文件夹不会丢失）
------------------------------------------------------------
• 原厂配置冷备与 SSH 私钥：~/Documents/ZTEPlus
• 加密保存的连接配置档案：~/Library/Application Support/ZTEPlus-Tool

四、命令行 / AI MCP 高级用法（可选）
------------------------------------------------------------
  ./zteplus-tool --version
  ./zteplus-tool --cli inspect --host 192.168.5.1
  ./zteplus-tool --cli backup --host 192.168.5.1 --password <原厂密码>
  ./zteplus-tool mcp --help
EOF
chmod 0644 "${BUNDLE_DIR}/${README_NAME}"
chmod 0755 "$BUNDLE_DIR"

# Create a fresh UTF-8-flagged zip archive with a single top-level folder so
# extraction never litters the user's Downloads folder, never creates a broken
# outer ".app", and preserves UTF-8 filenames + exact POSIX permissions on every OS.
rm -f "$OUT_ZIP_ABS"
python3 - "$STAGE_DIR" "$BUNDLE_DIR_NAME" "$OUT_ZIP_ABS" "$LAUNCHER_NAME" "$README_NAME" "$BIN_NAME" <<'PY'
import os
import stat
import sys
import time
import zipfile

stage_dir, bundle_name, out_zip, launcher_name, readme_name, bin_name = sys.argv[1:7]
root_dir = os.path.join(stage_dir, bundle_name)
utf8_flag = 0x800


def make_zip_info(arcname: str, full_path: str, is_dir: bool) -> zipfile.ZipInfo:
    st = os.lstat(full_path)
    dt = time.localtime(st.st_mtime)[:6]
    if dt[0] < 1980:
        dt = (1980, 1, 1, 0, 0, 0)
    zi = zipfile.ZipInfo(filename=arcname, date_time=dt)
    zi.flag_bits |= utf8_flag
    zi.create_system = 3  # Unix
    if is_dir:
        mode = stat.S_IFDIR | 0o755
        zi.compress_type = zipfile.ZIP_STORED
    else:
        perm = stat.S_IMODE(st.st_mode)
        mode = stat.S_IFREG | perm
        zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = mode << 16
    return zi


with zipfile.ZipFile(out_zip, "w", allowZip64=True) as zf:
    zf.writestr(make_zip_info(bundle_name + "/", root_dir, True), b"")
    for entry in (launcher_name, readme_name, bin_name):
        full = os.path.join(root_dir, entry)
        arc = f"{bundle_name}/{entry}"
        with open(full, "rb") as f:
            data = f.read()
        zf.writestr(make_zip_info(arc, full, False), data)

# Verify archive integrity, UTF-8 flags, single top-level folder, required
# files, and exact 0755 executable bits using structured zipfile metadata.
required_files = {
    f"{bundle_name}/{launcher_name}": 0o755,
    f"{bundle_name}/{readme_name}": 0o644,
    f"{bundle_name}/{bin_name}": 0o755,
}
with zipfile.ZipFile(out_zip, "r") as zf:
    bad = zf.testzip()
    if bad is not None:
        sys.exit(f"ERROR: zip integrity check failed on entry: {bad}")
    infos = {zi.filename: zi for zi in zf.infolist()}
    top_levels = {name.split("/", 1)[0] for name in infos if name.strip("/")}
    if top_levels != {bundle_name}:
        sys.exit(f"ERROR: zip root must contain only '{bundle_name}', got: {sorted(top_levels)}")
    for req_name, want_mode in required_files.items():
        zi = infos.get(req_name)
        if zi is None:
            sys.exit(f"ERROR: expected entry missing from zip: {req_name}")
        if any(ord(ch) > 127 for ch in req_name) and (zi.flag_bits & utf8_flag) == 0:
            sys.exit(f"ERROR: UTF-8 flag (0x800) not set for non-ASCII entry: {req_name}")
        got_mode = stat.S_IMODE(zi.external_attr >> 16)
        if got_mode != want_mode:
            sys.exit(f"ERROR: mode mismatch for {req_name}: got {oct(got_mode)}, want {oct(want_mode)}")
PY

echo "Packaged macOS launcher bundle: $OUT_ZIP_ABS (${CLEAN_VERSION}, ${ARCH})"
