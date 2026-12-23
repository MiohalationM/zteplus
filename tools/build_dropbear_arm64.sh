#!/usr/bin/env bash
# Reproducible build script for a minimal, 100% static MIT-licensed
# Dropbear 2026.94 multi-call binary (dropbear + dropbearkey) targeting
# 64-bit AArch64 musl Linux routers with stripped BusyBox v1.17.2 userlands
# (e.g., ZXSLC SR7011 / ZX279129, Linux 6.1.33, no /lib/ld-linux.so.3).
#
# Output (default):
#   companion/core/workflow/assets/dropbear-arm64.xz
#   (compressed with pure LZMA2 + CRC32 via `xz -9 --lzma2=dict=2MiB --check=crc32`
#   for BusyBox v1.17.2 `xzcat` compatibility — NO `--arm64` BCJ filter!)
#
# Usage:
#   tools/build_dropbear_arm64.sh [out-path]
#   DROPBEAR_TARBALL=/path/to/dropbear-2026.94.tar.bz2 tools/build_dropbear_arm64.sh
#
# Notes on Zig target flags for aarch64-linux-musl:
#   - -mcpu=generic keeps compatibility across Cortex-A53/A55/A7x cores without
#     assuming optional crypto extensions.
#   - -Wl,--strip-all is used at link time because `zig objcopy --strip-all`
#     is unimplemented in Zig 0.17.1.
#   - Never pass `--arm64` BCJ to `xz`: BusyBox v1.17.2 `xzcat` only supports
#     raw LZMA2 + CRC32 and rejects BCJ filters or CRC64 checks.

set -euo pipefail

DROPBEAR_VERSION="2026.94"
DROPBEAR_URL="https://matt.ucc.asn.au/dropbear/releases/dropbear-${DROPBEAR_VERSION}.tar.bz2"
DROPBEAR_SHA256="e098034a843699200c8c977a991fff73159735bf795d5f72ef672c41a6b1ae81"
TARGET="aarch64-linux-musl"
MCPU="generic"
MAX_XZ_BYTES=225280 # 220 KiB
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_PATH="${1:-${REPO_ROOT}/companion/core/workflow/assets/dropbear-arm64.xz}"

if [ -n "${ZIG_BIN:-}" ]; then
  ZIG="$ZIG_BIN"
elif [ -x /opt/homebrew/bin/zig ]; then
  ZIG="/opt/homebrew/bin/zig"
elif command -v zig >/dev/null 2>&1; then
  ZIG="$(command -v zig)"
else
  echo "ERROR: zig not found (set ZIG_BIN or install zig)" >&2
  exit 1
fi

for tool in tar bzip2 make xz python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "ERROR: required tool not found: $tool" >&2
    exit 1
  fi
done

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "ERROR: neither sha256sum nor shasum found" >&2
    exit 1
  fi
}

detect_jobs() {
  if command -v nproc >/dev/null 2>&1; then
    nproc
  elif command -v sysctl >/dev/null 2>&1; then
    sysctl -n hw.ncpu
  else
    echo 2
  fi
}

WORK_DIR="${WORK_DIR:-}"
CLEANUP_WORK=0
if [ -z "$WORK_DIR" ]; then
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dropbear-arm64-build.XXXXXX")"
  CLEANUP_WORK=1
else
  mkdir -p "$WORK_DIR"
fi
cleanup() {
  if [ "$CLEANUP_WORK" -eq 1 ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

TARBALL="${WORK_DIR}/dropbear-${DROPBEAR_VERSION}.tar.bz2"
if [ -n "${DROPBEAR_TARBALL:-}" ]; then
  cp -f "$DROPBEAR_TARBALL" "$TARBALL"
elif [ ! -f "$TARBALL" ]; then
  command -v curl >/dev/null 2>&1 || { echo "ERROR: curl not found" >&2; exit 1; }
  echo "[dropbear-arm64] Downloading ${DROPBEAR_URL}"
  curl -fsSL -o "$TARBALL" "$DROPBEAR_URL"
fi

ACTUAL_SHA256="$(sha256_file "$TARBALL")"
if [ "$ACTUAL_SHA256" != "$DROPBEAR_SHA256" ]; then
  echo "ERROR: SHA-256 mismatch for dropbear-${DROPBEAR_VERSION}.tar.bz2" >&2
  echo "  expected: ${DROPBEAR_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi
echo "[dropbear-arm64] Verified tarball SHA-256: ${ACTUAL_SHA256}"

SRC_DIR="${WORK_DIR}/dropbear-${DROPBEAR_VERSION}"
BIN_DIR="${WORK_DIR}/bin"
rm -rf "$SRC_DIR" "$BIN_DIR"
mkdir -p "$BIN_DIR"
tar -xjf "$TARBALL" -C "$WORK_DIR"

# Autotools wrapper scripts so CC/AR/RANLIB remain single executable paths.
cat > "${BIN_DIR}/zig-arm64-cc" <<EOF
#!/bin/sh
exec "${ZIG}" cc --target=${TARGET} -mcpu=${MCPU} "\$@"
EOF
cat > "${BIN_DIR}/zig-arm64-ar" <<EOF
#!/bin/sh
exec "${ZIG}" ar "\$@"
EOF
cat > "${BIN_DIR}/zig-arm64-ranlib" <<EOF
#!/bin/sh
exec "${ZIG}" ranlib "\$@"
EOF
chmod +x "${BIN_DIR}/zig-arm64-cc" "${BIN_DIR}/zig-arm64-ar" "${BIN_DIR}/zig-arm64-ranlib"

cat > "${SRC_DIR}/localoptions.h" <<'EOF'
#define DROPBEAR_SVR_PASSWORD_AUTH 0
#define DROPBEAR_SVR_PAM_AUTH 0
#define DROPBEAR_SVR_PUBKEY_AUTH 1
#define DROPBEAR_CLI_PROXYCMD 0
#define DROPBEAR_X11FWD 0
#define DROPBEAR_SVR_AGENTFWD 0
#define DROPBEAR_DSS 0
#define DROPBEAR_ED25519 1
#define DROPBEAR_ECDSA 1
#define DROPBEAR_RSA 1
#define DROPBEAR_CHACHA20POLY1305 1
#define DROPBEAR_CURVE25519 1
#define DROPBEAR_SHA2_256_HMAC 1
#define DROPBEAR_SHA1_HMAC 0
#define DROPBEAR_SMALL_CODE 1
#define DEFAULT_PATH "/usr/bin:/bin:/usr/sbin:/sbin"
#define DROPBEAR_SFTPSERVER 0
EOF

echo "[dropbear-arm64] Using Zig $("${ZIG}" version) (${ZIG})"
echo "[dropbear-arm64] SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "[dropbear-arm64] Preprocessor check (must define __aarch64__)"
MACROS="$("${BIN_DIR}/zig-arm64-cc" -dM -E -x c /dev/null)"
grep -q '^#define __aarch64__ 1$' <<< "$MACROS" || { echo "ERROR: __aarch64__ not defined" >&2; exit 1; }

echo "[dropbear-arm64] Configuring Dropbear ${DROPBEAR_VERSION} for ${TARGET} (-mcpu=${MCPU})"
# Keep --disable-harden for small, deterministic static musl output matching
# tools/build_dropbear_arm5.sh.
(
  cd "$SRC_DIR"
  CC="${BIN_DIR}/zig-arm64-cc" \
  AR="${BIN_DIR}/zig-arm64-ar" \
  RANLIB="${BIN_DIR}/zig-arm64-ranlib" \
  CFLAGS="-Os -ffunction-sections -fdata-sections" \
  LTM_CFLAGS="-Os -ffunction-sections -fdata-sections" \
  LDFLAGS="-static -Wl,--gc-sections -Wl,--build-id=none" \
  ./configure \
    --host="${TARGET}" \
    --disable-zlib \
    --disable-wtmp \
    --disable-wtmpx \
    --disable-lastlog \
    --disable-utmp \
    --disable-utmpx \
    --disable-harden \
    --disable-pam \
    --disable-pututline \
    --disable-pututxline

  JOBS="$(detect_jobs)"
  echo "[dropbear-arm64] Building dropbearmulti (dropbear + dropbearkey) with -j${JOBS}"
  make -j"$JOBS" PROGRAMS="dropbear dropbearkey" MULTI=1 STATIC=1 \
    LDFLAGS="-static -Wl,--gc-sections -Wl,--build-id=none -Wl,--strip-all" STRIP=":"
)

RAW_BIN="${SRC_DIR}/dropbearmulti"
[ -f "$RAW_BIN" ] || { echo "ERROR: missing ${RAW_BIN}" >&2; exit 1; }

TMP_XZ="${WORK_DIR}/dropbear-arm64.xz"
# Pure LZMA2 + CRC32 only (NO --arm64 BCJ filter) for BusyBox v1.17.2 xzcat.
xz -9 --lzma2=dict=2MiB --check=crc32 -c "$RAW_BIN" > "$TMP_XZ"

python3 - "$TMP_XZ" "$MAX_XZ_BYTES" "$DROPBEAR_VERSION" <<'PY'
import lzma, struct, sys

xz_path, max_xz, version = sys.argv[1], int(sys.argv[2]), sys.argv[3]
xz_bytes = open(xz_path, "rb").read()
if len(xz_bytes) > max_xz:
    raise SystemExit(f"ERROR: compressed size {len(xz_bytes)} exceeds limit {max_xz}")

# Verify BusyBox v1.17.2 compatible pure LZMA2 + CRC32 XZ container (no BCJ).
if xz_bytes[:6] != b"\xfd7zXZ\x00":
    raise SystemExit("ERROR: missing XZ stream magic")
if xz_bytes[6] != 0x00 or (xz_bytes[7] & 0x0F) != 0x01:
    raise SystemExit(
        f"ERROR: XZ check type must be CRC32 (0x01), got flags {xz_bytes[6]:02x} {xz_bytes[7]:02x}"
    )
if xz_bytes[12] == 0:
    raise SystemExit("ERROR: empty XZ stream (no data block)")
block_flags = xz_bytes[13]
num_filters = (block_flags & 0x03) + 1
if num_filters != 1:
    raise SystemExit(
        f"ERROR: XZ stream must use exactly 1 filter (pure LZMA2, no --arm64 BCJ), got {num_filters}"
    )
pos = 14
def read_vli(buf, offset):
    val, shift = 0, 0
    while True:
        b = buf[offset]
        offset += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, offset
        shift += 7
if block_flags & 0x40:
    _, pos = read_vli(xz_bytes, pos)
if block_flags & 0x80:
    _, pos = read_vli(xz_bytes, pos)
filter_id, _ = read_vli(xz_bytes, pos)
if filter_id != 0x21:
    raise SystemExit(
        f"ERROR: XZ filter must be pure LZMA2 (0x21), got {hex(filter_id)}"
    )

raw = lzma.decompress(xz_bytes)
if raw[:4] != b"\x7fELF":
    raise SystemExit("ERROR: missing ELF magic")
ei_class, ei_data = raw[4], raw[5]
e_type, e_machine = struct.unpack_from("<HH", raw, 16)
e_phoff = struct.unpack_from("<Q", raw, 32)[0]
e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 54)

if ei_class != 2 or ei_data != 1 or e_type != 2 or e_machine != 0xB7:
    raise SystemExit(
        f"ERROR: unexpected ELF header class={ei_class} data={ei_data} "
        f"type={e_type} machine={hex(e_machine)}"
    )
for i in range(e_phnum):
    p_type = struct.unpack_from("<I", raw, e_phoff + i * e_phentsize)[0]
    if p_type == 3:
        raise SystemExit("ERROR: binary carries PT_INTERP (not static)")
    if p_type == 2:
        raise SystemExit("ERROR: binary carries PT_DYNAMIC (not static)")

required = [
    f"SSH-2.0-dropbear_{version}".encode(),
    b"dropbear",
    b"dropbearkey",
    b"authorized_keys",
    b"Directory containing authorized_keys file",
    b"Bad -D",
    b"/usr/bin:/bin:/usr/sbin:/sbin",
    b"ssh-ed25519",
    b"ecdsa-sha2-nistp256",
    b"rsa-sha2-256",
    b"chacha20-poly1305@openssh.com",
    b"curve25519-sha256",
    b"hmac-sha2-256",
]
for s in required:
    if s not in raw:
        raise SystemExit(f"ERROR: missing expected string {s!r}")

forbidden = [b"hmac-sha1", b"ssh-dss", b"sftp-server", b"Dropbear password", b"/Users/", b"/home/"]
for s in forbidden:
    if s in raw:
        raise SystemExit(f"ERROR: unexpected string {s!r}")

print(
    f"[dropbear-arm64] Verified ELF64 AArch64 static binary (pure LZMA2 CRC32 XZ): "
    f"raw={len(raw)} B, xz={len(xz_bytes)} B"
)
PY

mkdir -p "$(dirname "$OUT_PATH")"
mv -f "$TMP_XZ" "$OUT_PATH"
OUT_SHA256="$(sha256_file "$OUT_PATH")"
RAW_BYTES="$(python3 -c 'import lzma, sys; print(len(lzma.decompress(open(sys.argv[1], "rb").read())))' "$OUT_PATH")"
XZ_BYTES="$(wc -c < "$OUT_PATH" | tr -d ' ')"

echo "[dropbear-arm64] Output: ${OUT_PATH}"
echo "[dropbear-arm64] Raw size: ${RAW_BYTES} B"
echo "[dropbear-arm64] XZ size:  ${XZ_BYTES} B"
echo "[dropbear-arm64] XZ SHA-256: ${OUT_SHA256}"
