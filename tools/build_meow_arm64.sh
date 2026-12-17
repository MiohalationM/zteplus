#!/usr/bin/env bash
# Reproducible build recipe: meow-rs (Rust) -> static aarch64-musl ELF, SQLite-free.
#
# Produces, in the output directory:
#   meow-raw            stripped static aarch64 ELF (PT_INTERP absent)
#   meow.dict4m.xz      LZMA2 / dict=4 MiB / CRC32 xz, same settings as the
#                       mihomo-lite-lowmem baseline (8,566,696 B)
#   meow-sha256.txt     sha256 of the raw binary + the xz
#   build-info.txt      tag, commit SHA, rustc, feature list, sizes
#
# Usage (inside WSL2, Debian/Ubuntu):
#   tools/build_meow_arm64.sh [out-dir]
#   MEOW_PROFILE=sr7100 MEOW_OFFLINE=1 tools/build_meow_arm64.sh
#   MEOW_PROFILE=sr7100-o3 MEOW_OFFLINE=1 tools/build_meow_arm64.sh
# Offline mode requires a clean checkout at the pinned commit and cached tools.
#
# Requirements installed by the script when missing (apt, root):
#   build-essential cmake pkg-config xz-utils git perl curl file
#   musl-tools gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
# plus rustup + the aarch64-unknown-linux-musl target and cargo-zigbuild.

set -euo pipefail

TARGET=aarch64-unknown-linux-musl
MEOW_REPO=https://github.com/meow-rs/meow-rs
# Pinned meow-rs 0.31.1 commit (see SOURCE-OFFER.md).
MEOW_COMMIT="${MEOW_COMMIT:-8795f507d2785c03573b8b45e3d9910d2634c0c1}"

# Same functional surface as mihomo-lite-lowmem, minus SQLite.
# Deliberately absent: logbook, traffic-ledger (both pull rusqlite).
FEATURES="${FEATURES:-ss,ss-obfs,trojan,vless,vless-vision,vless-encryption,vmess,snell,hysteria2,anytls,wireguard,ech-tls-tunnel,mux,shadow-tls,restls,jls,dns-server,dns-encrypted,dns-doh-h2,dns-quic,listener-http,listener-socks5,listener-tproxy,listener-mixed,listener-tun,listener-shadowsocks,api-tls,public-suffix}"

SRC="${MEOW_SRC:-/root/lab0012/meow-rs}"

log() { echo "[build-meow] $*"; }

PROFILE="${MEOW_PROFILE:-baseline}"
case "$PROFILE" in
  baseline) default_out=/root/lab0012/out ;;
  sr7100|sr7100-o3)
    default_out="/root/lab0012/out-$PROFILE"
    # rustc 1.100.1 assumes optional AES/SHA2 for cortex-a53. SR7100 has
    # ASIMD and CRC32 but lacks the crypto extensions (device profile §1.2).
    if [[ -v RUSTFLAGS || -v CARGO_ENCODED_RUSTFLAGS ]]; then
      log "unset RUSTFLAGS and CARGO_ENCODED_RUSTFLAGS for SR7100 builds"; exit 1
    fi
    export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-cpu=cortex-a53 -C target-feature=-aes,-sha2"
    export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/root/lab0012/target-$PROFILE}"
    if [[ "$PROFILE" == sr7100-o3 ]]; then
      export CARGO_PROFILE_RELEASE_OPT_LEVEL=3
    else
      export CARGO_PROFILE_RELEASE_OPT_LEVEL=z
    fi
    ;;
  *) log "unknown MEOW_PROFILE: $PROFILE"; exit 2 ;;
esac
OUT=$(realpath -m "${1:-$default_out}")
if [[ -n ${CARGO_TARGET_DIR:-} ]]; then
  CARGO_TARGET_DIR=$(realpath -m "$CARGO_TARGET_DIR")
fi
export PATH="$HOME/.cargo/bin:$PATH"

if [[ ${MEOW_OFFLINE:-0} == 1 ]]; then
  export CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
  cd "$SRC"
else
# --- dependencies -----------------------------------------------------------
need_pkgs=""
for p in cmake pkg-config xz git perl curl file make g++ cc; do
  command -v "$p" >/dev/null 2>&1 || need_pkgs="$need_pkgs $p"
done
if [ -n "$need_pkgs" ]; then
  log "installing apt packages:$need_pkgs"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq build-essential cmake pkg-config xz-utils git perl curl \
    file musl-tools gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu
fi

if ! command -v cargo >/dev/null 2>&1; then
  log "installing rustup (minimal profile)"
  curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
fi

# --- zig + cargo-zigbuild (the upstream release path for this target) -------
if ! command -v zig >/dev/null 2>&1; then
  log "installing zig 0.13.0"
  curl -sSL https://ziglang.org/download/0.13.0/zig-linux-x86_64-0.13.0.tar.xz -o /tmp/zig.tar.xz
  mkdir -p /opt/zig && tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1
  ln -sf /opt/zig/zig /usr/local/bin/zig
fi
cargo-zigbuild --version >/dev/null 2>&1 || cargo install --locked cargo-zigbuild --version 0.23.2

# --- source -----------------------------------------------------------------
if [ ! -d "$SRC/.git" ]; then
  mkdir -p "$(dirname "$SRC")"
  git clone "$MEOW_REPO" "$SRC"
fi
cd "$SRC"
git fetch --all --tags --quiet || true
git checkout --quiet "$MEOW_COMMIT"

# rust-toolchain.toml pins the compiler; the target must be added to THAT
# channel, not to floating stable.
tc=$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"([^"]+)".*/\1/p' rust-toolchain.toml | head -n1)
[ -n "$tc" ] || tc=stable
rustup toolchain install "$tc" --profile minimal --no-self-update >/dev/null 2>&1 || true
rustup target add --toolchain "$tc" "$TARGET"
fi

COMMIT=$(git rev-parse HEAD)
if [[ "$COMMIT" != "$MEOW_COMMIT" ]] || ! git diff --quiet HEAD --; then
  log "expected clean meow-rs checkout at $MEOW_COMMIT"; exit 1
fi
TAG=$(git describe --tags --always 2>/dev/null || echo none)
RUSTC=$(rustc -V)

# --- build ------------------------------------------------------------------
log "building $TARGET @ $COMMIT ($TAG)"
log "features: $FEATURES"
CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-8}" \
  cargo zigbuild --release --locked --target "$TARGET" --bin meow \
  --no-default-features --features "$FEATURES"

BIN="${CARGO_TARGET_DIR:-target}/$TARGET/release/meow"
[ -f "$BIN" ] || { log "missing $BIN"; exit 1; }

# --- verify static ELF and SQLite-free dependency graph ---------------------
FILE_INFO=$(file "$BIN")
log "$FILE_INFO"
# Consume the full pipe under pipefail (grep -q can give readelf SIGPIPE).
if readelf -l "$BIN" | grep INTERP >/dev/null; then
  log "FATAL: binary carries PT_INTERP (not static)"; exit 1
fi
tree=$(cargo tree --locked --target "$TARGET" --no-default-features --features "$FEATURES" -e normal,build)
if [[ "$tree" == *sqlite* ]]; then
  log "FATAL: SQLite in target dependency graph"; exit 1
fi

# --- package ----------------------------------------------------------------
mkdir -p "$OUT"
cp "$BIN" "$OUT/meow-raw"
# xz: LZMA2, 4 MiB dictionary, CRC32 (required by stock BusyBox xzcat).
xz -k -f -9e --lzma2=dict=4MiB --check=crc32 --stdout "$OUT/meow-raw" > "$OUT/meow.dict4m.xz"
sha256sum "$OUT/meow-raw" "$OUT/meow.dict4m.xz" | tee "$OUT/meow-sha256.txt"

RAW=$(stat -c%s "$OUT/meow-raw")
XZ=$(stat -c%s "$OUT/meow.dict4m.xz")
{
  echo "repo=$MEOW_REPO"
  echo "tag=$TAG"
  echo "commit=$COMMIT"
  echo "target=$TARGET"
  echo "rustc=$RUSTC"
  echo "profile=$PROFILE"
  echo "target_rustflags=${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS:-}"
  echo "opt_level=${CARGO_PROFILE_RELEASE_OPT_LEVEL:-upstream}"
  echo "features=$FEATURES"
  echo "raw_bytes=$RAW"
  echo "xz_bytes=$XZ"
  echo "raw_mib=$(awk -v b="$RAW" 'BEGIN{printf "%.2f", b/1048576}')"
  echo "xz_mib=$(awk -v b="$XZ" 'BEGIN{printf "%.2f", b/1048576}')"
  echo "file=$FILE_INFO"
} | tee "$OUT/build-info.txt"

log "done: $OUT/meow-raw ($RAW B), $OUT/meow.dict4m.xz ($XZ B)"
