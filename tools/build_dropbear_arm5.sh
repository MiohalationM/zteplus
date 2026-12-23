#!/usr/bin/env bash
# Reproducible build script for a minimal, 100% static MIT-licensed
# Dropbear 2026.94 multi-call binary (dropbear + dropbearkey) targeting
# 32-bit ARM EABI5 soft-float Linux without VFP/NEON (e.g., ZXHN E2631 /
# ZX279128S, Linux 4.1.25, # CONFIG_VFP is not set).
#
# Output (default):
#   companion/core/workflow/assets/dropbear-arm5.xz
#   (compressed with xz -9 --lzma2=dict=2MiB --check=crc32 for BusyBox xzcat)
#
# Usage:
#   tools/build_dropbear_arm5.sh [out-path]
#   DROPBEAR_TARBALL=/path/to/dropbear-2026.94.tar.bz2 tools/build_dropbear_arm5.sh
#
# Notes on Zig 0.17.1 target flags for arm-linux-musleabi:
#   - -mcpu=generic+soft_float fails compiling musl's `bx` (needs armv4t).
#   - -mcpu=generic+v5te+soft_float lacks ldrex/strex so Zig 0.17.1 libzigc.a
#     fails linking (__sync_val_compare_and_swap_4 / _1, __sync_lock_test_and_set_1).
#   - -mcpu=generic+v7a+soft_float (and omitting -mcpu) still defines
#     __ARM_FP=0xc / __ARM_VFPV2__ / __ARM_VFPV3__ and emits Tag_FP_arch=3
#     (VFPv3-D16), which crashes with SIGILL when CONFIG_VFP is not set.
#   - -mcpu=generic+v6+soft_float defines __SOFTFP__=1 with NO __ARM_FP, NO
#     VFP/NEON .ARM.attributes tags, 0 VFP/NEON instructions in .text,
#     e_flags=0x5000200 (EABI5 soft-float), and native ARMv6 ldrex/strex
#     compatible with both ARMv6 and ARMv7-A soft-float Cortex-A9 cores.
#   - -Wl,--strip-all is used at link time because `zig objcopy --strip-all`
#     is unimplemented in Zig 0.17.1.

set -euo pipefail

DROPBEAR_VERSION="2026.94"
DROPBEAR_URL="https://matt.ucc.asn.au/dropbear/releases/dropbear-${DROPBEAR_VERSION}.tar.bz2"
DROPBEAR_SHA256="e098034a843699200c8c977a991fff73159735bf795d5f72ef672c41a6b1ae81"
TARGET="arm-linux-musleabi"
MCPU="generic+v6+soft_float"
MAX_XZ_BYTES=225280 # 220 KiB
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1767225600}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_PATH="${1:-${REPO_ROOT}/companion/core/workflow/assets/dropbear-arm5.xz}"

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
  WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/dropbear-arm5-build.XXXXXX")"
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
  echo "[dropbear-arm5] Downloading ${DROPBEAR_URL}"
  curl -fsSL -o "$TARBALL" "$DROPBEAR_URL"
fi

ACTUAL_SHA256="$(sha256_file "$TARBALL")"
if [ "$ACTUAL_SHA256" != "$DROPBEAR_SHA256" ]; then
  echo "ERROR: SHA-256 mismatch for dropbear-${DROPBEAR_VERSION}.tar.bz2" >&2
  echo "  expected: ${DROPBEAR_SHA256}" >&2
  echo "  actual:   ${ACTUAL_SHA256}" >&2
  exit 1
fi
echo "[dropbear-arm5] Verified tarball SHA-256: ${ACTUAL_SHA256}"

SRC_DIR="${WORK_DIR}/dropbear-${DROPBEAR_VERSION}"
BIN_DIR="${WORK_DIR}/bin"
rm -rf "$SRC_DIR" "$BIN_DIR"
mkdir -p "$BIN_DIR"
tar -xjf "$TARBALL" -C "$WORK_DIR"

# Autotools wrapper scripts so CC/AR/RANLIB remain single executable paths.
cat > "${BIN_DIR}/zig-arm-cc" <<EOF
#!/bin/sh
exec "${ZIG}" cc --target=${TARGET} -mcpu=${MCPU} "\$@"
EOF
cat > "${BIN_DIR}/zig-arm-ar" <<EOF
#!/bin/sh
exec "${ZIG}" ar "\$@"
EOF
cat > "${BIN_DIR}/zig-arm-ranlib" <<EOF
#!/bin/sh
exec "${ZIG}" ranlib "\$@"
EOF
chmod +x "${BIN_DIR}/zig-arm-cc" "${BIN_DIR}/zig-arm-ar" "${BIN_DIR}/zig-arm-ranlib"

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

echo "[dropbear-arm5] Using Zig $("${ZIG}" version) (${ZIG})"
echo "[dropbear-arm5] SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
echo "[dropbear-arm5] Preprocessor check (must be soft-float with no VFP/NEON)"
MACROS="$("${BIN_DIR}/zig-arm-cc" -dM -E -x c /dev/null)"
grep -q '^#define __SOFTFP__ 1$' <<< "$MACROS" || { echo "ERROR: __SOFTFP__ not defined" >&2; exit 1; }
if grep -qE '^#define (__ARM_FP[[:space:]]|__ARM_NEON|__ARM_VFPV)' <<< "$MACROS"; then
  echo "ERROR: hardware FP/VFP/NEON macro unexpectedly defined:" >&2
  echo "$MACROS" | grep -E '^#define (__ARM_FP[[:space:]]|__ARM_NEON|__ARM_VFPV)' >&2
  exit 1
fi

echo "[dropbear-arm5] Configuring Dropbear ${DROPBEAR_VERSION} for ${TARGET} (-mcpu=${MCPU})"
# Note: --disable-harden is needed for static ARMv5 musl compatibility because
# Zig/musl static linking on arm-linux-musleabi with older Linux 4.1.25 ARM
# EABI5 kernels can fail or emit unsupported hardening stubs (RELRO/PIE/SSP).
(
  cd "$SRC_DIR"
  CC="${BIN_DIR}/zig-arm-cc" \
  AR="${BIN_DIR}/zig-arm-ar" \
  RANLIB="${BIN_DIR}/zig-arm-ranlib" \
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
  echo "[dropbear-arm5] Building dropbearmulti (dropbear + dropbearkey) with -j${JOBS}"
  make -j"$JOBS" PROGRAMS="dropbear dropbearkey" MULTI=1 STATIC=1 \
    LDFLAGS="-static -Wl,--gc-sections -Wl,--build-id=none -Wl,--strip-all" STRIP=":"
)

RAW_BIN="${SRC_DIR}/dropbearmulti"
[ -f "$RAW_BIN" ] || { echo "ERROR: missing ${RAW_BIN}" >&2; exit 1; }

# Also link an unstripped copy temporarily to audit mapping-symbol-delimited
# .text regions for any accidental VFP/NEON instructions.
DEBUG_BIN="${WORK_DIR}/dropbearmulti.debug"
(
  cd "$SRC_DIR"
  rm -f "$RAW_BIN"
  make PROGRAMS="dropbear dropbearkey" MULTI=1 STATIC=1 \
    LDFLAGS="-static -Wl,--gc-sections -Wl,--build-id=none" STRIP=":"
  cp -f "$RAW_BIN" "$DEBUG_BIN"
  rm -f "$RAW_BIN"
  make PROGRAMS="dropbear dropbearkey" MULTI=1 STATIC=1 \
    LDFLAGS="-static -Wl,--gc-sections -Wl,--build-id=none -Wl,--strip-all" STRIP=":"
)

TMP_XZ="${WORK_DIR}/dropbear-arm5.xz"
xz -9 --lzma2=dict=2MiB --check=crc32 -c "$RAW_BIN" > "$TMP_XZ"

python3 - "$TMP_XZ" "$DEBUG_BIN" "$MAX_XZ_BYTES" "$DROPBEAR_VERSION" <<'PY'
import lzma, struct, sys

xz_path, debug_path, max_xz, version = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
xz_bytes = open(xz_path, "rb").read()
if len(xz_bytes) > max_xz:
    raise SystemExit(f"ERROR: compressed size {len(xz_bytes)} exceeds limit {max_xz}")

raw = lzma.decompress(xz_bytes)
if raw[:4] != b"\x7fELF":
    raise SystemExit("ERROR: missing ELF magic")
ei_class, ei_data = raw[4], raw[5]
e_type, e_machine, _, _, e_phoff, e_shoff, e_flags = struct.unpack_from("<HHIIIII", raw, 16)
e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 42)
e_shentsize, e_shnum, _ = struct.unpack_from("<HHH", raw, 46)

if ei_class != 1 or ei_data != 1 or e_type != 2 or e_machine != 0x28:
    raise SystemExit(f"ERROR: unexpected ELF header class={ei_class} data={ei_data} type={e_type} machine={hex(e_machine)}")
if (e_flags & 0x200) == 0 or (e_flags & 0x400) != 0:
    raise SystemExit(f"ERROR: unexpected e_flags={hex(e_flags)} (expected soft-float)")
for i in range(e_phnum):
    p_type = struct.unpack_from("<I", raw, e_phoff + i * e_phentsize)[0]
    if p_type == 3:
        raise SystemExit("ERROR: binary carries PT_INTERP (not static)")

# Verify .ARM.attributes contains no Tag_FP_arch (10) or Tag_Advanced_SIMD_arch (12).
found_attrs = False
for i in range(e_shnum):
    _, sh_type, _, _, sh_off, sh_size = struct.unpack_from("<IIIIII", raw, e_shoff + i * e_shentsize)
    if sh_type == 0x70000003:
        found_attrs = True
        b = raw[sh_off:sh_off + sh_size]
        pos = 5
        pos = b.index(b"\x00", pos) + 1
        pos += 1  # File subsection tag (1)
        sub_len = struct.unpack_from("<I", b, pos)[0]
        pos += 4
        sub_end = pos + sub_len - 5
        while pos < sub_end:
            tag = b[pos]
            pos += 1
            if tag in (4, 5, 32, 65, 67):
                pos = b.index(b"\x00", pos) + 1
            else:
                val = b[pos]
                pos += 1
                if tag in (10, 12):
                    raise SystemExit(f"ERROR: forbidden VFP/NEON .ARM.attributes tag {tag}={val}")
if not found_attrs:
    raise SystemExit("ERROR: missing .ARM.attributes section")

# Scan unstripped .text using $a/$t/$d mapping symbols for VFP/NEON opcodes.
dbg = open(debug_path, "rb").read()
_, _, _, _, _, d_shoff, _ = struct.unpack_from("<HHIIIII", dbg, 16)
d_shentsize, d_shnum, d_shstrndx = struct.unpack_from("<HHH", dbg, 46)
d_shdrs = [struct.unpack_from("<IIIIIIIIII", dbg, d_shoff + i * d_shentsize) for i in range(d_shnum)]
shstr_off = d_shdrs[d_shstrndx][4]
def sh_name(idx):
    return dbg[shstr_off + idx:dbg.index(b"\x00", shstr_off + idx)].decode()

text_s = next(s for s in d_shdrs if sh_name(s[0]) == ".text")
symtab = next(s for s in d_shdrs if s[1] == 2)
strtab_off = d_shdrs[symtab[6]][4]
text_start, text_end = text_s[3], text_s[3] + text_s[5]

maps = []
for off in range(symtab[4], symtab[4] + symtab[5], 16):
    st_name, st_value = struct.unpack_from("<II", dbg, off)
    name = dbg[strtab_off + st_name:dbg.index(b"\x00", strtab_off + st_name)].decode("ascii", "replace")
    if name in ("$a", "$t", "$d") or name.startswith(("$a.", "$t.", "$d.")):
        if text_start <= st_value < text_end:
            maps.append((st_value, name[1]))
maps.sort()
if not maps:
    raise SystemExit("ERROR: no ARM/Thumb mapping symbols found in unstripped binary")

for idx, (addr, kind) in enumerate(maps):
    end = maps[idx + 1][0] if idx + 1 < len(maps) else text_end
    if kind == "a":
        for a in range(addr, end, 4):
            ins = struct.unpack_from("<I", dbg, text_s[4] + (a - text_start))[0]
            if (ins >> 28) == 0xF:
                if 0xF2000000 <= ins <= 0xF4FFFFFF:
                    raise SystemExit(f"ERROR: ARM NEON instruction {hex(ins)} at {hex(a)}")
            else:
                cp = (ins >> 8) & 0xF
                is_cp = ((ins >> 25) & 0x7) == 0b110 or ((ins >> 24) & 0xF) == 0b1110
                if is_cp and cp in (10, 11):
                    raise SystemExit(f"ERROR: ARM VFP instruction {hex(ins)} at {hex(a)}")
    elif kind == "t":
        a = addr
        while a + 2 <= end:
            foff = text_s[4] + (a - text_start)
            hw1 = struct.unpack_from("<H", dbg, foff)[0]
            if (hw1 & 0xF800) in (0xE800, 0xF000, 0xF800) and a + 4 <= end:
                hw2 = struct.unpack_from("<H", dbg, foff + 2)[0]
                if (hw1 & 0xFE00) in (0xEC00, 0xEE00) and ((hw2 >> 8) & 0xF) in (10, 11):
                    raise SystemExit(f"ERROR: Thumb VFP instruction at {hex(a)}")
                if (hw1 & 0xEF00) == 0xEF00 or (hw1 & 0xFF10) == 0xF900:
                    raise SystemExit(f"ERROR: Thumb NEON instruction at {hex(a)}")
                a += 4
            else:
                a += 2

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
    f"[dropbear-arm5] Verified ELF32 ARM EABI5 soft-float static binary: "
    f"raw={len(raw)} B, xz={len(xz_bytes)} B, e_flags={hex(e_flags)}, 0 VFP/NEON hits"
)
PY

mkdir -p "$(dirname "$OUT_PATH")"
mv -f "$TMP_XZ" "$OUT_PATH"
OUT_SHA256="$(sha256_file "$OUT_PATH")"
RAW_BYTES="$(python3 -c 'import lzma, sys; print(len(lzma.decompress(open(sys.argv[1], "rb").read())))' "$OUT_PATH")"
XZ_BYTES="$(wc -c < "$OUT_PATH" | tr -d ' ')"

echo "[dropbear-arm5] Output: ${OUT_PATH}"
echo "[dropbear-arm5] Raw size: ${RAW_BYTES} B"
echo "[dropbear-arm5] XZ size:  ${XZ_BYTES} B"
echo "[dropbear-arm5] XZ SHA-256: ${OUT_SHA256}"
