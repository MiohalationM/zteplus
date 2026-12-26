# `tools/multicall_box` — ZTEPlus 插件 Multi-call Binary PoC 工具

将多个官方 Go 插件按需组合编译为单个 BusyBox 风格静态可执行文件（`zteplus-box`），通过 `argv[0]` 软链或子命令分发，同时保留 RPKG 多进程隔离与独立 `cgroup` 限额。完整设计与实测数据见 [`docs/design/MULTICALL-PLUGIN-BOX-POC.md`](../../docs/design/MULTICALL-PLUGIN-BOX-POC.md)。

## 用法

```bash
# 1. 运行 100% 离线单测（无需联网，使用合成 stub applet 验证编译与分发）
python3 -m unittest discover -s tools/multicall_box -v

# 2. 按需拉取官方插件仓，编出 5 合 1 ARM64 静态二进制 + 官方参数 xz 包
python3 tools/multicall_box/build_box.py \
  --fetch \
  --applets stdlib-5 \
  --arch arm64 --xz \
  --out /tmp/zteplus-box-arm64

# 3. 打包为 RPKG v1.1 共享运行时包（kind=runtime, entry_mode=xz_runtime，可用 verify_rpkg.py 校验）
python3 tools/multicall_box/build_box.py \
  --fetch \
  --applets stdlib-5 \
  --arch arm64 --xz \
  --version 2.1.0 \
  --pack-rpkg /tmp/zteplus-box-arm64.rpkg \
  --emit-shims /tmp/zteplus-shims \
  --out /tmp/zteplus-box-arm64

# 4. 在临时目录内将纯标准库 applet 编译进 zteplus-compact 单文件宿主（不修改仓库源码树与 go.mod）
python3 tools/multicall_box/build_box.py \
  --plugins-dir /path/to/plugins \
  --compact-host-src src/zteplus \
  --applets ddns,home-dns \
  --arch arm64 --xz \
  --out /tmp/zteplus-compact-arm64

# 5. 复现全部 8 插件 ARM64 体积矩阵 + Linux 5 进程 smaps_rollup PSS 对比
python3 tools/multicall_box/build_box.py --fetch --benchmark

# 6. 从本地源码加入组播转单播，保留现有八个插件
# 需要同级目录 zteplus-plugin-mcast-relay/applet/，不改变公开 all 预设
python3 tools/multicall_box/build_box.py \
  --plugins-dir /path/to/plugins --applets all,mcast-relay \
  --arch arm64 --xz --out /tmp/zteplus-box-with-relay
```

薄壳 `run.sh` 按以下顺序自动解析共享运行时：`RPKG_DEP_BIN` → `RPKG_SHARED_BOX` → `RPKG_BUILTIN_BOX --applet` → 独立运行提示。

> `--applets all` 包含全部 8 个官方插件（含使用 Unix Socket Web UI 的 `ssh-tunnel`，`web_port=0`）；`stdlib-5` 与 `stdlib-6` 保持纯标准库组合。
> 若已本地克隆各插件仓库（位于 `<dir>/zteplus-plugin-*`），传入 `--plugins-dir <dir>` 即可完全离线构建（不加 `--fetch`）。
> 若包含非标准库插件（`wg-panel` WireGuard 或 `ssh-tunnel` SSH 内网穿透）且本机 Go 模块缓存未预热，可追加 `--online-go`；多个非标准库插件同时选中时会自动合并 `go.mod` / `go.sum`。`--compact-host-src` 仅允许零第三方依赖的纯标准库 applet。
