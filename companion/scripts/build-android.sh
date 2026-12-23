#!/usr/bin/env bash
# Build the ZTEPlus Companion Android APK (gomobile AAR + Gradle APK + SHA-256).
#
# Usable both locally and inside GitHub Actions (ubuntu-latest).
#
# Usage:
#   companion/scripts/build-android.sh [output-apk] [version]
#
# Optional environment variables:
#   OUTPUT_APK                Output APK path (default: <repo>/dist/ZTEPlus-Tool-android-arm64.apk for signed release,
#                             or <repo>/dist/ZTEPlus-Tool-android-debug-preview.apk for local/preview debug builds)
#   VERSION                   Release version name (e.g. 1.0.0 or v1.0.0)
#   ANDROID_VERSION_NAME      Alternative version name override
#   ANDROID_VERSION_CODE      Explicit integer versionCode override
#   ANDROID_BUILD_TYPE        "release" or "debug" (default: release if ANDROID_KEYSTORE_PATH is set, else debug)
#   REQUIRE_RELEASE_SIGNING   Set to "1" to fail loudly if release keystore env vars are missing
#   SKIP_GOMOBILE_IF_AAR_EXISTS Set to "1" to reuse an existing prebuilt companion/android/app/libs/zteplus.aar (CI cache)
#   GOMOBILE_TARGET           gomobile -target value (default: android/arm64)
#   GOMOBILE_VERSION          Pinned golang.org/x/mobile pseudo-version (default: v0.0.0-20261210021432-8278c22f72ca)
#   ANDROID_API               gomobile -androidapi level (default: 26)
#   ZTEPLUS_ABIS              Gradle -PzteplusAbis value (default: arm64-v8a)
#   GRADLE_CMD                Explicit gradle / gradlew binary path
#   ANDROID_KEYSTORE_PATH     Path to release keystore (.jks / .keystore)
#   ANDROID_KEYSTORE_PASSWORD Keystore password (required when ANDROID_KEYSTORE_PATH is set)
#   ANDROID_KEY_ALIAS         Key alias (required when ANDROID_KEYSTORE_PATH is set)
#   ANDROID_KEY_PASSWORD      Key password (required when ANDROID_KEYSTORE_PATH is set)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPANION_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${COMPANION_DIR}/.." && pwd)"
ANDROID_DIR="${COMPANION_DIR}/android"
AAR_OUT="${ANDROID_DIR}/app/libs/zteplus.aar"

RAW_OUTPUT_APK="${1:-${OUTPUT_APK:-}}"
RAW_VERSION="${2:-${VERSION:-${ANDROID_VERSION_NAME:-}}}"
REQUIRE_RELEASE_SIGNING="${REQUIRE_RELEASE_SIGNING:-0}"
SKIP_GOMOBILE_IF_AAR_EXISTS="${SKIP_GOMOBILE_IF_AAR_EXISTS:-0}"
GOMOBILE_TARGET="${GOMOBILE_TARGET:-android/arm64}"
GOMOBILE_VERSION="${GOMOBILE_VERSION:-v0.0.0-20261210021432-8278c22f72ca}"
ANDROID_API="${ANDROID_API:-26}"
ZTEPLUS_ABIS="${ZTEPLUS_ABIS:-arm64-v8a}"

if [ ! -d "${COMPANION_DIR}/core/mobile" ]; then
  echo "ERROR: companion/core/mobile not found under ${COMPANION_DIR}" >&2
  exit 1
fi

if [ ! -f "${ANDROID_DIR}/build.gradle.kts" ]; then
  echo "ERROR: Android Gradle project not found under ${ANDROID_DIR}" >&2
  exit 1
fi

for cmd in go java; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found on PATH: $cmd" >&2
    exit 1
  fi
done

# Detect Android SDK.
ANDROID_SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$ANDROID_SDK" ]; then
  for candidate in "${HOME}/Android/Sdk" "${HOME}/Library/Android/sdk" "/usr/local/lib/android/sdk"; do
    if [ -d "$candidate" ]; then
      ANDROID_SDK="$candidate"
      break
    fi
  done
fi

if [ -z "$ANDROID_SDK" ] || [ ! -d "$ANDROID_SDK" ]; then
  echo "ERROR: Android SDK not found. Set ANDROID_HOME or ANDROID_SDK_ROOT." >&2
  exit 1
fi

export ANDROID_HOME="$ANDROID_SDK"
export ANDROID_SDK_ROOT="$ANDROID_SDK"

# Detect Android NDK.
ANDROID_NDK="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"
if [ -z "$ANDROID_NDK" ] || [ ! -d "$ANDROID_NDK" ]; then
  if [ -d "${ANDROID_SDK}/ndk" ]; then
    LATEST_NDK="$(find "${ANDROID_SDK}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1 || true)"
    if [ -n "$LATEST_NDK" ] && [ -d "$LATEST_NDK" ]; then
      ANDROID_NDK="$LATEST_NDK"
    fi
  fi
fi
if [ -z "$ANDROID_NDK" ] || [ ! -d "$ANDROID_NDK" ]; then
  if [ -d "${ANDROID_SDK}/ndk-bundle" ]; then
    ANDROID_NDK="${ANDROID_SDK}/ndk-bundle"
  fi
fi

if [ -z "$ANDROID_NDK" ] || [ ! -d "$ANDROID_NDK" ]; then
  echo "ERROR: Android NDK not found under ${ANDROID_SDK}. Set ANDROID_NDK_HOME or install NDK via sdkmanager." >&2
  exit 1
fi

export ANDROID_NDK_HOME="$ANDROID_NDK"
export ANDROID_NDK_ROOT="$ANDROID_NDK"

# Resolve Gradle executable.
if [ -n "${GRADLE_CMD:-}" ]; then
  GRADLE="$GRADLE_CMD"
elif [ -x "${ANDROID_DIR}/gradlew" ]; then
  GRADLE="${ANDROID_DIR}/gradlew"
elif command -v gradle >/dev/null 2>&1; then
  GRADLE="$(command -v gradle)"
else
  echo "ERROR: gradle not found. Install Gradle 8.11.1 or run via gradle/actions/setup-gradle@v4." >&2
  exit 1
fi

# Validate release keystore parameters and determine build type.
HAS_RELEASE_KEYSTORE=0
if [ -n "${ANDROID_KEYSTORE_PATH:-}" ]; then
  if [ ! -f "$ANDROID_KEYSTORE_PATH" ]; then
    echo "ERROR: ANDROID_KEYSTORE_PATH does not exist: ${ANDROID_KEYSTORE_PATH}" >&2
    exit 1
  fi
  if [ -z "${ANDROID_KEYSTORE_PASSWORD:-}" ] || [ -z "${ANDROID_KEY_ALIAS:-}" ] || [ -z "${ANDROID_KEY_PASSWORD:-}" ]; then
    echo "ERROR: ANDROID_KEYSTORE_PATH is set, but one of ANDROID_KEYSTORE_PASSWORD / ANDROID_KEY_ALIAS / ANDROID_KEY_PASSWORD is empty." >&2
    exit 1
  fi
  HAS_RELEASE_KEYSTORE=1
fi

if [ "$REQUIRE_RELEASE_SIGNING" = "1" ] && [ "$HAS_RELEASE_KEYSTORE" -ne 1 ]; then
  echo "ERROR: REQUIRE_RELEASE_SIGNING=1 requires ANDROID_KEYSTORE_PATH, ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, and ANDROID_KEY_PASSWORD." >&2
  exit 1
fi

BUILD_TYPE="${ANDROID_BUILD_TYPE:-}"
if [ -z "$BUILD_TYPE" ]; then
  if [ "$HAS_RELEASE_KEYSTORE" -eq 1 ]; then
    BUILD_TYPE="release"
  else
    BUILD_TYPE="debug"
  fi
fi

case "$BUILD_TYPE" in
  release)
    if [ "$HAS_RELEASE_KEYSTORE" -ne 1 ]; then
      echo "ERROR: release build requires a valid release keystore (set ANDROID_KEYSTORE_PATH, ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS, ANDROID_KEY_PASSWORD; or use ANDROID_BUILD_TYPE=debug for a local preview build)." >&2
      exit 1
    fi
    GRADLE_TASK="assembleRelease"
    ;;
  debug)
    GRADLE_TASK="assembleDebug"
    if [ "$HAS_RELEASE_KEYSTORE" -ne 1 ]; then
      echo "[android] ANDROID_KEYSTORE_PATH not set; building local/preview debug APK (${GRADLE_TASK})."
    fi
    ;;
  *)
    echo "ERROR: unsupported ANDROID_BUILD_TYPE '${BUILD_TYPE}' (expected 'release' or 'debug')" >&2
    exit 1
    ;;
esac

if [ "$BUILD_TYPE" = "release" ] && [ "$HAS_RELEASE_KEYSTORE" -eq 1 ]; then
  OUTPUT_APK="${RAW_OUTPUT_APK:-${REPO_ROOT}/dist/ZTEPlus-Tool-android-arm64.apk}"
else
  if [ -z "$RAW_OUTPUT_APK" ]; then
    OUTPUT_APK="${REPO_ROOT}/dist/ZTEPlus-Tool-android-debug-preview.apk"
  else
    RAW_BASE="$(basename "$RAW_OUTPUT_APK")"
    case "$RAW_BASE" in
      *debug*|*preview*)
        OUTPUT_APK="$RAW_OUTPUT_APK"
        ;;
      *)
        OUTPUT_APK="$(dirname "$RAW_OUTPUT_APK")/ZTEPlus-Tool-android-debug-preview.apk"
        echo "[android] WARNING: building without release signing; outputting preview APK ${OUTPUT_APK} instead of release-named ${RAW_BASE}." >&2
        ;;
    esac
  fi
fi

# Compute optional version properties.
CLEAN_VERSION="${RAW_VERSION#v}"
VERSION_CODE="${ANDROID_VERSION_CODE:-}"
if [ -z "$VERSION_CODE" ] && [ -n "$CLEAN_VERSION" ]; then
  # Parse leading MAJOR.MINOR.PATCH -> MAJOR*10000 + MINOR*100 + PATCH (e.g. 1.0.0 -> 10000).
  SEMVER_CORE="${CLEAN_VERSION%%-*}"
  SEMVER_CORE="${SEMVER_CORE%%+*}"
  if [[ "$SEMVER_CORE" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    V_MAJ=$((10#${BASH_REMATCH[1]}))
    V_MIN=$((10#${BASH_REMATCH[2]}))
    V_PAT=$((10#${BASH_REMATCH[3]}))
    VERSION_CODE=$((V_MAJ * 10000 + V_MIN * 100 + V_PAT))
    if [ "$VERSION_CODE" -lt 1 ]; then
      VERSION_CODE=1
    fi
  fi
fi

# Resolve output APK absolute path before changing directory.
OUT_DIR_RAW="$(dirname "$OUTPUT_APK")"
mkdir -p "$OUT_DIR_RAW"
OUT_DIR_ABS="$(cd "$OUT_DIR_RAW" && pwd)"
OUT_APK_ABS="${OUT_DIR_ABS}/$(basename "$OUTPUT_APK")"

if [ "$SKIP_GOMOBILE_IF_AAR_EXISTS" = "1" ] && [ -s "$AAR_OUT" ]; then
  echo "[android] Reusing cached prebuilt AAR: ${AAR_OUT} ($(wc -c < "$AAR_OUT" | tr -d ' ') bytes)"
else
  # Ensure GOPATH/bin is on PATH and install pinned gomobile/gobind if needed.
  if [ -z "${GOMOBILE_VERSION}" ]; then
    echo "ERROR: GOMOBILE_VERSION must not be empty" >&2
    exit 1
  fi
  GOPATH_BIN="$(go env GOPATH)/bin"
  mkdir -p "${GOPATH_BIN}"
  export PATH="${GOPATH_BIN}:${PATH}"

  INSTALLED_GOMOBILE_VER=""
  if [ -f "${GOPATH_BIN}/.gomobile-version" ]; then
    INSTALLED_GOMOBILE_VER="$(tr -d '[:space:]' < "${GOPATH_BIN}/.gomobile-version")"
  fi
  if [ ! -x "${GOPATH_BIN}/gomobile" ] || [ ! -x "${GOPATH_BIN}/gobind" ] || [ "${INSTALLED_GOMOBILE_VER}" != "${GOMOBILE_VERSION}" ]; then
    echo "[android] Installing gomobile & gobind @ ${GOMOBILE_VERSION}..."
    GOBIN="${GOPATH_BIN}" go install "golang.org/x/mobile/cmd/gomobile@${GOMOBILE_VERSION}"
    GOBIN="${GOPATH_BIN}" go install "golang.org/x/mobile/cmd/gobind@${GOMOBILE_VERSION}"
    printf '%s\n' "${GOMOBILE_VERSION}" > "${GOPATH_BIN}/.gomobile-version"
  fi

  echo "[android] SDK: ${ANDROID_HOME}"
  echo "[android] NDK: ${ANDROID_NDK_HOME}"
  echo "[android] Initializing gomobile..."
  gomobile init

  # Snapshot companion/go.mod and go.sum so temporary golang.org/x/mobile/bind
  # resolution never dirties the Git working tree.
  MOD_BACKUP_DIR="$(mktemp -d)"
  MOD_MODIFIED=0

  restore_gomod() {
    if [ "$MOD_MODIFIED" -eq 1 ]; then
      cp -f "${MOD_BACKUP_DIR}/go.mod" "${COMPANION_DIR}/go.mod"
      if [ -f "${MOD_BACKUP_DIR}/go.sum" ]; then
        cp -f "${MOD_BACKUP_DIR}/go.sum" "${COMPANION_DIR}/go.sum"
      else
        rm -f "${COMPANION_DIR}/go.sum"
      fi
      MOD_MODIFIED=0
    fi
  }

  cleanup() {
    restore_gomod
    rm -rf "$MOD_BACKUP_DIR"
  }
  trap cleanup EXIT

  cp "${COMPANION_DIR}/go.mod" "${MOD_BACKUP_DIR}/go.mod"
  if [ -f "${COMPANION_DIR}/go.sum" ]; then
    cp "${COMPANION_DIR}/go.sum" "${MOD_BACKUP_DIR}/go.sum"
  fi
  MOD_MODIFIED=1

  echo "[android] Binding zteplus-companion/core/mobile -> ${AAR_OUT}..."
  mkdir -p "${ANDROID_DIR}/app/libs"
  (
    cd "$COMPANION_DIR" || exit 1
    if ! grep -q 'golang\.org/x/mobile' go.mod; then
      go get "golang.org/x/mobile/bind@${GOMOBILE_VERSION}" "golang.org/x/mobile/bind/java@${GOMOBILE_VERSION}"
    fi
  )

  (
    cd "$COMPANION_DIR" || exit 1
    MOBILE_LDFLAGS="-s -w"
    if [ -n "${CLEAN_VERSION:-}" ]; then
      MOBILE_LDFLAGS="-s -w -X zteplus-companion/core/mobile.Version=${CLEAN_VERSION}"
    fi
    gomobile bind \
      -target="${GOMOBILE_TARGET}" \
      -androidapi "${ANDROID_API}" \
      -javapkg=io.zteplus.core \
      -ldflags "${MOBILE_LDFLAGS}" \
      -o "${AAR_OUT}" \
      ./core/mobile
  )

  # Restore go.mod/go.sum immediately after bind finishes.
  restore_gomod

  if [ ! -s "$AAR_OUT" ]; then
    echo "ERROR: gomobile bind did not produce ${AAR_OUT}" >&2
    exit 1
  fi
  echo "[android] Built AAR: ${AAR_OUT} ($(wc -c < "$AAR_OUT" | tr -d ' ') bytes)"
fi

# Invoke Gradle to assemble the APK.
GRADLE_ARGS=(--no-daemon "-PzteplusAbis=${ZTEPLUS_ABIS}")
if [ -n "$CLEAN_VERSION" ]; then
  GRADLE_ARGS+=("-PzteplusVersion=${CLEAN_VERSION}")
fi
if [ -n "$VERSION_CODE" ]; then
  GRADLE_ARGS+=("-PzteplusVersionCode=${VERSION_CODE}")
fi
GRADLE_ARGS+=("$GRADLE_TASK")

echo "[android] Running Gradle: ${GRADLE} ${GRADLE_ARGS[*]}"
(
  cd "$ANDROID_DIR" || exit 1
  "$GRADLE" "${GRADLE_ARGS[@]}"
)

# Locate produced APK. Never fall back to app-release-unsigned.apk.
if [ "$BUILD_TYPE" = "release" ]; then
  BUILT_APK="${ANDROID_DIR}/app/build/outputs/apk/release/app-release.apk"
  if [ ! -s "$BUILT_APK" ]; then
    if [ -f "${ANDROID_DIR}/app/build/outputs/apk/release/app-release-unsigned.apk" ]; then
      echo "ERROR: refusing unsigned release APK (${ANDROID_DIR}/app/build/outputs/apk/release/app-release-unsigned.apk); valid release signing is required." >&2
    else
      echo "ERROR: signed release APK not found: ${BUILT_APK}" >&2
    fi
    exit 1
  fi
else
  BUILT_APK="${ANDROID_DIR}/app/build/outputs/apk/debug/app-debug.apk"
  if [ ! -s "$BUILT_APK" ]; then
    echo "ERROR: debug APK not found: ${BUILT_APK}" >&2
    exit 1
  fi
fi

cp -f "$BUILT_APK" "$OUT_APK_ABS"

# Write companion .sha256 checksum file.
OUT_BASENAME="$(basename "$OUT_APK_ABS")"
(
  cd "$OUT_DIR_ABS" || exit 1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$OUT_BASENAME" > "${OUT_BASENAME}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$OUT_BASENAME" > "${OUT_BASENAME}.sha256"
  else
    echo "ERROR: neither sha256sum nor shasum found on PATH" >&2
    exit 1
  fi
)

APK_SIZE="$(wc -c < "$OUT_APK_ABS" | tr -d ' ')"
APK_SHA="$(awk '{print $1}' "${OUT_APK_ABS}.sha256")"
echo "[android] Output APK: ${OUT_APK_ABS} (${APK_SIZE} bytes, build=${BUILD_TYPE})"
echo "[android] SHA-256:    ${APK_SHA}"
