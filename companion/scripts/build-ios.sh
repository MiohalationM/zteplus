#!/usr/bin/env bash
# Build the ZTEPlus-Tool iOS unsigned IPA (Go c-archive XCFramework + XcodeGen + xcodebuild + SHA-256).
#
# Usable both locally on macOS and inside GitHub Actions (macos-15+).
# Produces an unsigned IPA suitable for SideStore, AltStore, TrollStore, and
# personal-team re-signing, with zero embedded DEVELOPMENT_TEAM or certificates.
#
# Usage:
#   companion/scripts/build-ios.sh [output-ipa] [version]
#
# Optional environment variables:
#   OUTPUT_IPA               Output IPA path (default: <repo>/dist/ZTEPlus-Tool-ios-arm64.ipa)
#   VERSION                  Release version string (e.g. 2.3.5 or v2.3.5)
#   IOS_BUILD_NUMBER         Explicit integer CFBundleVersion override
#   IOS_MIN_VERSION          Minimum iOS deployment target (default: 16.0)
#   IOS_INCLUDE_SIMULATOR    Set to "1" to include an iphonesimulator arm64 slice in ZTEPlusCore.xcframework
#   SKIP_GO_BUILD_IF_XCF_EXISTS  Set to "1" to reuse an existing companion/ios/Vendor/ZTEPlusCore.xcframework

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPANION_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${COMPANION_DIR}/.." && pwd)"
IOS_DIR="${COMPANION_DIR}/ios"
VENDOR_DIR="${IOS_DIR}/Vendor"
XCF_OUT="${VENDOR_DIR}/ZTEPlusCore.xcframework"
HEADERS_DIR="${IOS_DIR}/Headers"

RAW_OUTPUT_IPA="${1:-${OUTPUT_IPA:-}}"
RAW_VERSION="${2:-${VERSION:-}}"
IOS_MIN_VERSION="${IOS_MIN_VERSION:-16.0}"
IOS_INCLUDE_SIMULATOR="${IOS_INCLUDE_SIMULATOR:-0}"
SKIP_GO_BUILD_IF_XCF_EXISTS="${SKIP_GO_BUILD_IF_XCF_EXISTS:-0}"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ERROR: iOS IPA build requires macOS with Xcode." >&2
  exit 1
fi

for cmd in go xcodebuild xcrun xcodegen plutil zip unzip shasum; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found on PATH: $cmd" >&2
    exit 1
  fi
done

if [ ! -f "${IOS_DIR}/project.yml" ]; then
  echo "ERROR: XcodeGen spec not found at ${IOS_DIR}/project.yml" >&2
  exit 1
fi

if [ ! -f "${HEADERS_DIR}/ZTEPlusCore.h" ] || [ ! -f "${HEADERS_DIR}/module.modulemap" ]; then
  echo "ERROR: C bridge headers missing under ${HEADERS_DIR}" >&2
  exit 1
fi

OUTPUT_IPA="${RAW_OUTPUT_IPA:-${REPO_ROOT}/dist/ZTEPlus-Tool-ios-arm64.ipa}"
CLEAN_VERSION="${RAW_VERSION#v}"
if [ -z "$CLEAN_VERSION" ]; then
  CLEAN_VERSION="$(awk -F'=' '/^MARKETING_VERSION[[:space:]]*=/{gsub(/[[:space:]]/, "", $2); print $2; exit}' "${IOS_DIR}/Config/Base.xcconfig")"
fi
if [ -z "$CLEAN_VERSION" ]; then
  CLEAN_VERSION="2.3.5"
fi

BUILD_NUMBER="${IOS_BUILD_NUMBER:-}"
SEMVER_CORE="${CLEAN_VERSION%%-*}"
SEMVER_CORE="${SEMVER_CORE%%+*}"
PLIST_VERSION="0.0.0"
if [[ "$SEMVER_CORE" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  PLIST_VERSION="$SEMVER_CORE"
  if [ -z "$BUILD_NUMBER" ]; then
    V_MAJ=$((10#${BASH_REMATCH[1]}))
    V_MIN=$((10#${BASH_REMATCH[2]}))
    V_PAT=$((10#${BASH_REMATCH[3]}))
    BUILD_NUMBER=$((V_MAJ * 10000 + V_MIN * 100 + V_PAT))
    if [ "$BUILD_NUMBER" -lt 1 ]; then
      BUILD_NUMBER=1
    fi
  fi
elif [ -z "$BUILD_NUMBER" ]; then
  BUILD_NUMBER=1
fi

OUT_DIR_RAW="$(dirname "$OUTPUT_IPA")"
mkdir -p "$OUT_DIR_RAW"
OUT_DIR_ABS="$(cd "$OUT_DIR_RAW" && pwd)"
OUT_IPA_ABS="${OUT_DIR_ABS}/$(basename "$OUTPUT_IPA")"

WORK_TMP="$(mktemp -d)"
cleanup() {
  rm -rf "$WORK_TMP"
}
trap cleanup EXIT

# 1) Build Go static C archive(s) and assemble ZTEPlusCore.xcframework.
if [ "$SKIP_GO_BUILD_IF_XCF_EXISTS" = "1" ] && [ -d "$XCF_OUT" ]; then
  echo "[ios] Reusing existing XCFramework: ${XCF_OUT}"
else
  SDK_DEV="$(xcrun --sdk iphoneos --show-sdk-path)"
  CC_DEV="$(xcrun --sdk iphoneos --find clang)"
  DEV_DIR="${WORK_TMP}/device"
  mkdir -p "${DEV_DIR}/headers"
  cp "${HEADERS_DIR}/ZTEPlusCore.h" "${HEADERS_DIR}/module.modulemap" "${DEV_DIR}/headers/"

  GO_LDFLAGS="-s -w -X zteplus-companion/core/mobile.Version=${CLEAN_VERSION}"
  echo "[ios] Building Go c-archive (iphoneos/arm64, version=${CLEAN_VERSION})..."
  (
    cd "$COMPANION_DIR" || exit 1
    CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
      CC="${CC_DEV}" \
      CGO_CFLAGS="-isysroot ${SDK_DEV} -arch arm64 -mios-version-min=${IOS_MIN_VERSION}" \
      CGO_LDFLAGS="-isysroot ${SDK_DEV} -arch arm64 -mios-version-min=${IOS_MIN_VERSION}" \
      go build -buildmode=c-archive -trimpath -ldflags "${GO_LDFLAGS}" \
      -o "${DEV_DIR}/libztepluscore.a" ./cmd/zteplus-ios-core
  )

  XCF_ARGS=(-library "${DEV_DIR}/libztepluscore.a" -headers "${DEV_DIR}/headers")

  if [ "$IOS_INCLUDE_SIMULATOR" = "1" ]; then
    SDK_SIM="$(xcrun --sdk iphonesimulator --show-sdk-path)"
    CC_SIM="$(xcrun --sdk iphonesimulator --find clang)"
    SIM_DIR="${WORK_TMP}/simulator"
    mkdir -p "${SIM_DIR}/headers"
    cp "${HEADERS_DIR}/ZTEPlusCore.h" "${HEADERS_DIR}/module.modulemap" "${SIM_DIR}/headers/"
    echo "[ios] Building Go c-archive (iphonesimulator/arm64, version=${CLEAN_VERSION})..."
    (
      cd "$COMPANION_DIR" || exit 1
      CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
        CC="${CC_SIM}" \
        CGO_CFLAGS="-isysroot ${SDK_SIM} -target arm64-apple-ios${IOS_MIN_VERSION}-simulator" \
        CGO_LDFLAGS="-isysroot ${SDK_SIM} -target arm64-apple-ios${IOS_MIN_VERSION}-simulator" \
        go build -buildmode=c-archive -trimpath -ldflags "${GO_LDFLAGS}" \
        -o "${SIM_DIR}/libztepluscore.a" ./cmd/zteplus-ios-core
    )
    XCF_ARGS+=(-library "${SIM_DIR}/libztepluscore.a" -headers "${SIM_DIR}/headers")
  fi

  mkdir -p "$VENDOR_DIR"
  rm -rf "$XCF_OUT"
  xcodebuild -create-xcframework "${XCF_ARGS[@]}" -output "$XCF_OUT" >/dev/null
  echo "[ios] Built XCFramework: ${XCF_OUT}"
fi

# 2) Run Foundation-only Swift core tests.
echo "[ios] Running ZTEPlusToolCore unit tests..."
swift test --package-path "${IOS_DIR}/Packages/ZTEPlusToolCore"

# 3) Generate Xcode project from SSoT project.yml.
echo "[ios] Generating Xcode project via XcodeGen..."
(
  cd "$IOS_DIR" || exit 1
  xcodegen generate --spec project.yml >/dev/null
)

# 4) Build unsigned Release .app for iphoneos/arm64.
DERIVED_DIR="${WORK_TMP}/DerivedData"
echo "[ios] Building unsigned Release .app (MARKETING_VERSION=${PLIST_VERSION}, CURRENT_PROJECT_VERSION=${BUILD_NUMBER}, go_version=${CLEAN_VERSION})..."
(
  cd "$IOS_DIR" || exit 1
  xcodebuild \
    -project ZTEPlusTool.xcodeproj \
    -scheme ZTEPlusTool \
    -configuration Release \
    -sdk iphoneos \
    -derivedDataPath "$DERIVED_DIR" \
    ARCHS=arm64 \
    ONLY_ACTIVE_ARCH=NO \
    CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGN_IDENTITY="" \
    DEVELOPMENT_TEAM="" \
    MARKETING_VERSION="${PLIST_VERSION}" \
    CURRENT_PROJECT_VERSION="${BUILD_NUMBER}" \
    build
)

APP_BUNDLE="${DERIVED_DIR}/Build/Products/Release-iphoneos/ZTEPlus-Tool.app"
if [ ! -d "$APP_BUNDLE" ]; then
  echo "ERROR: built .app bundle not found at ${APP_BUNDLE}" >&2
  exit 1
fi

# 5) Verify Info.plist & unsigned public artifact hygiene.
PLIST="${APP_BUNDLE}/Info.plist"
plutil -lint "$PLIST" >/dev/null
GOT_BUNDLE_ID="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$PLIST")"
GOT_SHORT_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$PLIST")"
GOT_BUILD_VER="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$PLIST")"
if [ "$GOT_BUNDLE_ID" != "io.github.miohalationm.zteplustool" ]; then
  echo "ERROR: unexpected CFBundleIdentifier '${GOT_BUNDLE_ID}'" >&2
  exit 1
fi
if [ "$GOT_SHORT_VER" != "$PLIST_VERSION" ]; then
  echo "ERROR: CFBundleShortVersionString '${GOT_SHORT_VER}' != '${PLIST_VERSION}'" >&2
  exit 1
fi

# Reject ad-hoc signatures too. Unexpected tool failures must fail closed.
EXECUTABLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$PLIST")"
if SIGN_INFO="$(LC_ALL=C codesign -dv "$APP_BUNDLE" 2>&1)" || ! grep -Fq 'code object is not signed at all' <<< "$SIGN_INFO"; then
  echo "ERROR: expected an unsigned app bundle: $SIGN_INFO" >&2
  exit 1
fi
if ! LOAD_COMMANDS="$(otool -l "$APP_BUNDLE/$EXECUTABLE")" || [[ -z "$LOAD_COMMANDS" || "$LOAD_COMMANDS" == *LC_CODE_SIGNATURE* ]]; then
  echo "ERROR: unsigned IPA executable failed Mach-O signature check" >&2
  exit 1
fi

# 6) Package Payload/ZTEPlus-Tool.app -> .ipa and verify archive integrity.
STAGE_DIR="${WORK_TMP}/stage"
mkdir -p "${STAGE_DIR}/Payload"
cp -R "$APP_BUNDLE" "${STAGE_DIR}/Payload/ZTEPlus-Tool.app"
rm -f "${STAGE_DIR}/Payload/ZTEPlus-Tool.app/embedded.mobileprovision"
rm -rf "${STAGE_DIR}/Payload/ZTEPlus-Tool.app/_CodeSignature"

rm -f "$OUT_IPA_ABS"
(
  cd "$STAGE_DIR" || exit 1
  zip -r -y -q "$OUT_IPA_ABS" Payload
)

unzip -tq "$OUT_IPA_ABS" >/dev/null

# 7) Emit basename-only .sha256 and self-verify.
OUT_BASENAME="$(basename "$OUT_IPA_ABS")"
(
  cd "$OUT_DIR_ABS" || exit 1
  shasum -a 256 "$OUT_BASENAME" > "${OUT_BASENAME}.sha256"
  shasum -a 256 -c "${OUT_BASENAME}.sha256" >/dev/null
)

IPA_SIZE="$(wc -c < "$OUT_IPA_ABS" | tr -d ' ')"
IPA_SHA="$(awk '{print $1}' "${OUT_IPA_ABS}.sha256")"
echo "[ios] Output IPA: ${OUT_IPA_ABS} (${IPA_SIZE} bytes, bundle=${GOT_BUNDLE_ID}, v${GOT_SHORT_VER} (${GOT_BUILD_VER}))"
echo "[ios] SHA-256:    ${IPA_SHA}"
