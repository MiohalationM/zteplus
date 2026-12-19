#!/usr/bin/env bash
# Package a cross-compiled macOS zteplus-tool binary into a clean folder zip
# containing a double-clickable ".command" launcher, the bare binary, and a
# concise Chinese tutorial (使用说明.txt).
#
# Why a launcher folder instead of an unsigned .app bundle:
#   Unsigned/unnotarized .app bundles downloaded via browsers or chat apps
#   trigger macOS Gatekeeper's harsh "app is damaged and can't be opened"
#   dialog. Shipping a ".command" launcher + bare binary avoids the broken-.app
#   trap, automatically clears com.apple.quarantine from the bundled binary,
#   keeps lifecycle management transparent (close Terminal to stop the local
#   server), and still preserves direct CLI/MCP usage.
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

for cmd in zip unzip; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: $cmd" >&2
    exit 1
  fi
done

CLEAN_VERSION="${RAW_VERSION#v}"
if [ -z "$CLEAN_VERSION" ]; then
  CLEAN_VERSION="1.1.0"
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

# Clear macOS download quarantine from the bundled binary so Gatekeeper does
# not block execution once this launcher is allowed.
if command -v xattr >/dev/null 2>&1; then
  xattr -d com.apple.quarantine "$BIN" 2>/dev/null || true
fi
chmod +x "$BIN" 2>/dev/null || true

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
适用路由器：中兴巡天 BE5100（ZXSLC SR7100，固件 V1.0.0.4B8.8000+）、问天 BE7200 Pro+（ZXSLC SR7410，固件 V1.0.0.7B4.8000+）等
项目主页：https://github.com/MiohalationM/zteplus

一、如何启动（两种方式任选）
------------------------------------------------------------
方式 1：双击启动（推荐）
  直接双击同目录下的「启动 ZTEPlus 工具箱.command」。
  • 若通过浏览器、QQ 或微信下载，首次双击 macOS 可能会提示
    「Apple 无法验证……是否包含恶意软件」：
    1) 点击弹窗中的「完成」（或「好」）；
    2) 打开「系统设置 → 隐私与安全性」，拉到最底部找到
       「已阻止使用 启动 ZTEPlus 工具箱.command」，点击「仍要打开」
       并输入开机密码确认一次；
    3) 之后每次直接双击即可秒开（启动脚本会自动清理 zteplus-tool 的
       隔离标记，无需再手动敲任何命令）；以后发现新版本时，直接在工具箱
       页面点击「一键更新工具箱」即可原地验签升级并重启，不再重复弹窗授权。

方式 2：终端直接运行（免弹窗）
  打开「终端（Terminal）」，输入 cd 后把本文件夹拖进去回车，再执行：
    xattr -cr . && ./zteplus-tool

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
     也支持选择本地 zteplus.xz / meow-rs.xz 离线安装）；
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

# Create a fresh zip archive with a single top-level folder so extraction never
# litters the user's Downloads folder and never creates a broken outer ".app".
rm -f "$OUT_ZIP_ABS"
(
  cd "$STAGE_DIR" || exit 1
  zip -q -r -y "$OUT_ZIP_ABS" "$BUNDLE_DIR_NAME"
)

# Verify archive integrity, single top-level folder, required files, and +x bits.
unzip -t -q "$OUT_ZIP_ABS"

ZIP_ENTRIES="$(unzip -Z1 "$OUT_ZIP_ABS")"
TOP_LEVEL="$(printf '%s\n' "$ZIP_ENTRIES" | awk -F/ 'NF > 0 {print $1}' | sort -u)"
if [ "$TOP_LEVEL" != "$BUNDLE_DIR_NAME" ]; then
  echo "ERROR: zip root must contain only '$BUNDLE_DIR_NAME', got: $TOP_LEVEL" >&2
  exit 1
fi
for required in \
  "${BUNDLE_DIR_NAME}/${LAUNCHER_NAME}" \
  "${BUNDLE_DIR_NAME}/${README_NAME}" \
  "${BUNDLE_DIR_NAME}/${BIN_NAME}"; do
  if ! printf '%s\n' "$ZIP_ENTRIES" | grep -Fxq "$required"; then
    echo "ERROR: expected entry missing from zip: $required" >&2
    exit 1
  fi
done

for exec_entry in \
  "${BUNDLE_DIR_NAME}/${LAUNCHER_NAME}" \
  "${BUNDLE_DIR_NAME}/${BIN_NAME}"; do
  META="$(unzip -Z "$OUT_ZIP_ABS" "$exec_entry")"
  if ! printf '%s\n' "$META" | grep -qE '^-rwx'; then
    echo "ERROR: executable bit not preserved for $exec_entry: $META" >&2
    exit 1
  fi
done

echo "Packaged macOS launcher bundle: $OUT_ZIP_ABS (${CLEAN_VERSION}, ${ARCH})"
