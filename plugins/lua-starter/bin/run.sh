#!/bin/sh
set -eu
for rt in "${RPKG_DEP_BIN:-}" "${RPKG_SHARED_BOX:-}"; do
  if [ -x "$rt" ] && "$rt" --has lua >/dev/null 2>&1; then
    exec "$rt" lua "$RPKG_PKG_DIR/app/main.lua"
  fi
done
echo "需要安装官方公共组件 zteplus-box (>= 2.6.0)" >&2
exit 1
