#!/usr/bin/env bash
# Package a cross-compiled macOS zteplus-tool binary into a clickable
# "ZTEPlus Tool.app" bundle inside a clean .zip archive.
#
# IMPORTANT:
#   1) The zip root MUST contain ONLY "ZTEPlus Tool.app/" (single top-level
#      entry) so macOS Archive Utility extracts the bundle directly instead of
#      wrapping multiple files inside an outer folder.
#   2) The output archive should end in ".zip" (not ".app.zip") so third-party
#      unarchivers that always create a parent folder never create a broken
#      outer "*.app" directory.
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
  CLEAN_VERSION="1.0.0"
fi

# Reject characters that would break XML in Info.plist.
case "$CLEAN_VERSION" in
  *'<'*|*'>'*|*'&'*|*'"'*|*"'"*)
    echo "ERROR: invalid version string for Info.plist: $CLEAN_VERSION" >&2
    exit 1
    ;;
esac

case "$ARCH" in
  arm64)
    PLIST_ARCH="arm64"
    ARCH_LABEL="Apple Silicon (arm64)"
    ;;
  amd64|x86_64)
    PLIST_ARCH="x86_64"
    ARCH_LABEL="Intel (amd64 / x86_64)"
    ;;
  *)
    echo "ERROR: unsupported macOS arch '$ARCH' (expected arm64 or amd64)" >&2
    exit 1
    ;;
esac

# Resolve absolute paths before changing directory.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ICON_ICNS="${SCRIPT_DIR}/../assets/AppIcon.icns"
if [ ! -s "$ICON_ICNS" ]; then
  echo "ERROR: macOS icon asset missing: $ICON_ICNS" >&2
  exit 1
fi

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

APP_NAME="ZTEPlus Tool.app"
APP_DIR="${STAGE_DIR}/${APP_NAME}"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

# Install binary with explicit executable permissions (0755) and app icon.
cp "$BINARY_ABS" "${MACOS_DIR}/zteplus-tool"
chmod 0755 "${MACOS_DIR}/zteplus-tool"
cp "$ICON_ICNS" "${RESOURCES_DIR}/AppIcon.icns"
chmod 0644 "${RESOURCES_DIR}/AppIcon.icns"

# Generate Info.plist.
cat >"${CONTENTS_DIR}/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>zh_CN</string>
	<key>CFBundleDisplayName</key>
	<string>ZTEPlus Tool</string>
	<key>CFBundleExecutable</key>
	<string>zteplus-tool</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>io.zteplus.tool</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>ZTEPlus Tool</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>${CLEAN_VERSION}</string>
	<key>CFBundleVersion</key>
	<string>${CLEAN_VERSION}</string>
	<key>LSArchitecturePriority</key>
	<array>
		<string>${PLIST_ARCH}</string>
	</array>
	<key>LSMinimumSystemVersion</key>
	<string>12.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSLocalNetworkUsageDescription</key>
	<string>ZTEPlus Tool 需要访问局域网内的中兴路由器管理界面（如 192.168.5.1），以完成体检、配置冷备、SSH 固化与恢复。</string>
</dict>
</plist>
EOF
chmod 0644 "${CONTENTS_DIR}/Info.plist"

# Place Gatekeeper README inside Contents/Resources so the zip root contains
# strictly one top-level entry ("ZTEPlus Tool.app/") and never triggers macOS
# Archive Utility wrapper folders.
cat >"${RESOURCES_DIR}/README-macOS.txt" <<EOF
ZTEPlus Tool ${CLEAN_VERSION} for macOS — ${ARCH_LABEL}
系统要求：macOS 12 (Monterey) 及以上（含 macOS 13–15 / 26 / 27）
============================================================

一、首次打开（解除 macOS Gatekeeper 隔离标记）
------------------------------------------------------------
本安装包由开源项目 GitHub Actions 自动交叉编译，未使用付费 Apple
Developer ID 签名与公证。通过浏览器、网盘或聊天软件传输解压后，
macOS Gatekeeper 可能会提示「已损坏，无法打开」或「无法验证开发者」。

只需在「终端（Terminal）」执行以下一行命令：

    xattr -cr "/path/to/ZTEPlus Tool.app"

（将 ZTEPlus Tool.app 直接拖进终端窗口即可自动填入路径。）
若在较新 macOS（如 macOS 15 / 26 / 27）上仍提示签名问题，可补执行一次本机 ad-hoc 签名：

    codesign --force --deep --sign - "/path/to/ZTEPlus Tool.app"

解除隔离后，直接双击 "ZTEPlus Tool.app" 即可启动（也可以先拖入
/Applications 再对 "/Applications/ZTEPlus Tool.app" 执行上述命令）。

二、使用与退出
------------------------------------------------------------
1. 双击启动后，程序仅监听本机回环地址 127.0.0.1:<随机端口>（一次性
   会话令牌校验），并优先以独立应用窗口打开图形向导（未安装 Chrome /
   Edge 时自动回退到 Safari 等默认浏览器）。
2. 如 macOS 弹出「允许访问本地网络上的设备」提示，请点击「允许」，
   以便访问路由器地址（默认 192.168.5.1）。
3. 使用完成后，在程序坞（Dock）右键 ZTEPlus Tool -> 退出（或按
   Command+Q）即可停止本机服务。

三、数据目录（删除或升级 .app 不会丢失备份和私钥）
------------------------------------------------------------
- 原厂配置冷备与 SSH 私钥：~/Documents/ZTEPlus
- 加密保存的配置档案：~/Library/Application Support/ZTEPlus-Tool

四、命令行模式（可选）
------------------------------------------------------------
    "./ZTEPlus Tool.app/Contents/MacOS/zteplus-tool" --cli inspect --host 192.168.5.1
    "./ZTEPlus Tool.app/Contents/MacOS/zteplus-tool" --version
EOF
chmod 0644 "${RESOURCES_DIR}/README-macOS.txt"

chmod 0755 "$APP_DIR" "$CONTENTS_DIR" "$MACOS_DIR" "$RESOURCES_DIR"

# Create a fresh zip archive preserving Unix file permissions.
# Only "$APP_NAME" is placed at the archive root so macOS Archive Utility
# extracts "ZTEPlus Tool.app" directly without creating a wrapper folder.
rm -f "$OUT_ZIP_ABS"
(
  cd "$STAGE_DIR" || exit 1
  zip -q -r -y "$OUT_ZIP_ABS" "$APP_NAME"
)

# Verify archive integrity, single top-level .app entry, required entries, and executable bit.
unzip -t -q "$OUT_ZIP_ABS"

ZIP_ENTRIES="$(unzip -Z1 "$OUT_ZIP_ABS")"
TOP_LEVEL="$(printf '%s\n' "$ZIP_ENTRIES" | awk -F/ 'NF > 0 {print $1}' | sort -u)"
if [ "$TOP_LEVEL" != "$APP_NAME" ]; then
  echo "ERROR: zip root must contain only '$APP_NAME', got: $TOP_LEVEL" >&2
  exit 1
fi
for required in \
  "ZTEPlus Tool.app/Contents/Info.plist" \
  "ZTEPlus Tool.app/Contents/MacOS/zteplus-tool" \
  "ZTEPlus Tool.app/Contents/Resources/" \
  "ZTEPlus Tool.app/Contents/Resources/AppIcon.icns" \
  "ZTEPlus Tool.app/Contents/Resources/README-macOS.txt"; do
  if ! printf '%s\n' "$ZIP_ENTRIES" | grep -Fxq "$required"; then
    echo "ERROR: expected entry missing from zip: $required" >&2
    exit 1
  fi
done

BIN_META="$(unzip -Z "$OUT_ZIP_ABS" "ZTEPlus Tool.app/Contents/MacOS/zteplus-tool")"
if ! printf '%s\n' "$BIN_META" | grep -qE '^-rwx'; then
  echo "ERROR: executable bit not preserved in zip metadata: $BIN_META" >&2
  exit 1
fi

echo "Packaged macOS app bundle: $OUT_ZIP_ABS (${CLEAN_VERSION}, ${ARCH})"
