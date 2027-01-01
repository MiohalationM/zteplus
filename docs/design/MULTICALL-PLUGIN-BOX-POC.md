# Multi-call Binary 插件运行时 PoC 设计与实测评估

> **状态**：早期 7 插件 PoC 基准档案（完整保留初版实测对照数据）。现网已基于本方案落地为唯一官方统一公共底座：[**`zteplus-box v2.6.0+`**](https://github.com/MiohalationM/zteplus-plugin-box)（9 合 1 官方插件 + 开放社区 Lua 5.1 / 7 项微工具运行时，`~3.31 MiB` `xz` / `~3.34 MiB` `.rpkg` / `11.44 MiB` raw），最新契约见 [`RPKG-V1.md`](RPKG-V1.md) 与 [`plugins/README.md`](../../plugins/README.md)。
>
> **配套脚本**：[`tools/multicall_box/build_box.py`](../../tools/multicall_box/build_box.py)（零第三方 Python 依赖，支持按需组合编译 ARM64 静态二进制与本地复现基准）。

## 1. 背景与动机

目前 7 个官方 Go 插件（`lan-speed`、`ddns`、`home-dns`、`net-capture`、`smart-qos`、`tailscale-ui`、`wg-panel`）各自独立编译打包。每个静态 ARM64 ELF 约 `6.1–7.0 MiB`（`xz -9e` 后约 `1.83–2.08 MiB`），其中绝大部分体积是重复打包的 Go `runtime`、`net/http`、`crypto/tls` 与 `encoding/json`。

当用户在小闪存/256 MiB 内存路由器上同时安装 5–7 个插件时，会叠加三层成本：
1. **闪存占用**：5 个纯标准库插件合计 `9.37 MiB`（`xz`），全部 7 个合计 `13.39 MiB`（`xz`，不含外部 `tailscaled`）。
2. **tmpfs 解压缓存占用**：各插件启动后解压至 tmpfs，5 个插件占 `31.06 MiB`、7 个占 `44.44 MiB`。
3. **运行期物理内存**：不同二进制文件对应不同 inode，Linux 页缓存无法跨进程共享 `.text`/`.rodata` 代码页，5 个进程各自独占一份 ~6 MiB 代码页。

对现有 7 个官方插件仓库的源码检查显示：
- 全部 7 个插件均**无 `func init()`**，也**无包级 `flag.*` 声明**（`flag` 均在 `main()` 内注册或直接解析 `os.Args`）。
- 其中 6 个插件（`lan-speed`、`ddns`、`home-dns`、`net-capture`、`smart-qos`、`tailscale-ui`）为纯 Go 标准库零第三方依赖。

因此它们天然适合在不破坏多进程隔离模型的前提下，按 BusyBox 思路合编为一个可自选组合的 **Multi-call Binary**（`zteplus-box`），通过 `argv[0]` 软链或子命令分发到各个插件的入口。

---

## 2. 实测数据

### 2.1 ARM64 静态体积与 `xz -9e` 压缩对比

编译参数与官方插件一致：`CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid='`，压缩参数为 `xz -T1 -9e --lzma2=dict=2MiB --check=crc32`。

#### 单插件基线

| 插件 | raw ARM64 ELF | `xz -9e` | 第三方 Go 依赖 |
|---|---:|---:|---|
| `lan-speed` | 6.25 MiB (`6,553,726 B`) | 1.88 MiB (`1,975,084 B`) | 无 |
| `ddns` | 6.38 MiB (`6,684,798 B`) | 1.92 MiB (`2,013,520 B`) | 无 |
| `home-dns` | 6.06 MiB (`6,357,118 B`) | 1.84 MiB (`1,926,504 B`) | 无 |
| `net-capture` | 6.06 MiB (`6,357,118 B`) | 1.83 MiB (`1,916,440 B`) | 无 |
| `smart-qos` | 6.31 MiB (`6,619,262 B`) | 1.91 MiB (`1,998,096 B`) | 无 |
| `tailscale-ui` | 6.38 MiB (`6,684,798 B`) | 1.93 MiB (`2,024,260 B`) | 无（外部 `tailscaled` 另计） |
| `wg-panel` | 7.00 MiB (`7,340,158 B`) | 2.08 MiB (`2,185,072 B`) | `wireguard-go` / `x/crypto` / `rsc.io/qr` |
| `zteplus` 主程序 | 11.38 MiB (`11,927,678 B`) | 3.30 MiB (`3,463,580 B`) | 无 |

#### Multi-call Binary 组合实测

| 组合 | 独立合计（raw / `xz`） | Multi-call（raw / `xz`） | Flash (`xz`) 节省 | tmpfs (raw) 节省 |
|---|---:|---:|---:|---:|
| 2 合 1（`ddns` + `home-dns`） | 12.44 / 3.76 MiB | **6.56 / 1.98 MiB** | **-47.3%**（-1.78 MiB） | **-47.2%**（-5.88 MiB） |
| 3 合 1（`lan-speed` + `net-capture` + `smart-qos`） | 18.63 / 5.62 MiB | **6.69 / 2.01 MiB** | **-64.2%**（-3.61 MiB） | **-64.1%**（-11.94 MiB） |
| 5 合 1（全部 5 个纯 stdlib 插件） | 31.06 / 9.37 MiB | **7.13 / 2.13 MiB** | **-77.3%**（-7.24 MiB） | **-77.1%**（-23.94 MiB） |
| 6 合 1（+ `tailscale-ui`，仍零三方依赖） | 37.44 / 11.30 MiB | **7.25 / 2.18 MiB** | **-80.8%**（-9.13 MiB） | **-80.6%**（-30.19 MiB） |
| 7 合 1（全部 7 个官方插件） | 44.44 / 13.39 MiB | **8.00 / 2.35 MiB** | **-82.4%**（-11.04 MiB） | **-82.0%**（-36.44 MiB） |
| `zteplus` 主程序 + 5 个纯 stdlib 插件 | 42.44 / 12.68 MiB | **12.19 / 3.51 MiB** | **-72.3%**（-9.17 MiB） | **-71.3%**（-30.25 MiB） |

> 在已支付一份 Go runtime 与标准库开销的前提下，5 个纯标准库插件合编进 `zteplus` 的净增量仅为 `213.5 KiB`（`xz`），平均每个插件实际业务代码约 `42.7 KiB`。

### 2.2 并发 5 进程真实物理内存（Linux `smaps_rollup`）

在 Linux 上同时启动 `lan-speed`、`ddns`、`home-dns`、`net-capture`、`smart-qos` 5 个真实服务（全部 HTTP 接口 `200 OK`、响应字节一致），`sync` 稳态下汇总 5 个进程的 `/proc/<pid>/smaps_rollup`：

| 指标（5 进程合计） | 5 个独立二进制 | 1 个 Multi-call 软链拉起 5 进程 | 变化 |
|---|---:|---:|---:|
| **总物理内存 `PSS`** | **34.90 MiB** (`35,736 KiB`) | **13.80 MiB** (`14,130 KiB`) | **-60.5%**（-21.10 MiB） |
| 其中 `Pss_File`（可执行/只读代码页） | 29.10 MiB (`29,800 KiB`) | **6.81 MiB** (`6,978 KiB`) | **-76.6%**（单进程 `Shared_Clean` ~6.6 MiB） |
| 其中 `Pss_Anon`（堆/栈等私有内存） | 5.80 MiB (`5,936 KiB`) | 6.98 MiB (`7,152 KiB`) | +1.19 MiB（每进程 ~240 KiB 类型元数据） |
| 进程边界 / 独立 `cgroup` / 独立权限 | 5 独立进程 | **仍为 5 独立进程** | 隔离模型不变 |

---

## 3. 与 RPKG 生态的演进方案对比

### 方案 A（推荐）：共享运行时 `zteplus-box` + 极薄插件 `.rpkg` 壳

保留每个插件独立的 `manifest.json`、进程、权限（`privileged`）、`cgroup` 内存限额、`web_ui.port`、`actions` 与 `RPKG_DATA_DIR`，仅共享只读可执行文件：

1. **上游各插件仓最小改造（100% 向后兼容）**：
   - 将 `cmd/<id>/*.go` 移入可导出包 `applet/`（仅把 `func main()` 改为 `func Main()`）。
   - 原 `cmd/<id>/main.go` 缩减为 3 行薄壳，独立发布 `.rpkg` 与社区市场一键安装保持零破坏。
2. **按需组合构建（Go build tags）**：
   - `go build -tags "applet_lan_speed,applet_ddns,applet_home_dns,applet_net_capture,applet_smart_qos" ./cmd/zteplus-box`
   - 支持本地命令或 GitHub Actions `workflow_dispatch` 勾选任意子集编译，输出单个 `zteplus-box.xz`。
3. **宿主注入与优雅回退**：
   - 宿主启动时若存在共享运行时包（或 `/tmp/zteplus/runtime/_shared/zteplus-box`），先由宿主进程（根 cgroup）解压一份只读二进制，通过环境变量 `RPKG_SHARED_BOX` 透传给插件。
   - 插件 `bin/run.sh` 优先探测：
     ```sh
     if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has ddns >/dev/null 2>&1; then
       exec "$RPKG_SHARED_BOX" ddns "$@"
     fi
     ```
   - 命中时免解压、直接共享代码页；未安装共享运行时、或用户从市场单独升级了某个新版独立 `.rpkg` 时自动回退到插件自带 `.xz`。
   - **薄壳 `.rpkg`**：配合共享运行时，单个插件包可缩减至约 `2 KiB`（仅 `manifest.json` + `bin/run.sh` + `scripts/*.sh`）。
4. **`cgroup v1` 记账注意事项**：
   - Linux `cgroup v1` 会把首次 fault-in / 写入 tmpfs 文件的页缓存计入首个触发者的 cgroup。因此共享 `zteplus-box` 应由**宿主进程在进入单个插件 cgroup 之前**解压至共享 tmpfs 路径，避免 ~7–8 MiB 共享文件占用某个 32 MiB 插件的独立内存配额。

### 方案 B（极小闪存备选）：`zteplus` 主程序通过可选 `-tags` 内置插件 applet

- `zteplus` 主二进制在 `main()` 入口增加 `argv[0]` / `zteplus applet <id>` 分发；默认构建不带任何插件（体积零增加），按需传入 `-tags` 可将 5 个纯 stdlib 插件以仅 `+213 KiB` 的代价直接编入 `zteplus`，连主程序与插件之间也共享同一份 Go runtime 代码页。
- **权衡**：内置插件随主程序发版绑定，适合 16 MiB 极小闪存机型或自定义编译场景；仍可通过外部 `.rpkg` 优先覆盖实现单插件升级。

### 方案 C（不推荐）：单进程合并运行

虽然可额外省下约 `~5 MiB` 的每进程 Go 堆基线，但会破坏 RPKG 最核心的插件独立 `cgroup` 限额、独立 `privileged` 隔离与单插件异常不拖垮主控的安全边界，且改造成本高，得不偿失。

---

## 4. 快速复现

详见 [`tools/multicall_box/README.md`](../../tools/multicall_box/README.md)：

```bash
# 1. 运行 100% 离线自测（合成 stub applet，验证构建、--list/--has、软链与子命令分发）
python3 -m unittest discover -s tools/multicall_box -v

# 2. 按需拉取官方插件并编译自定义 5 合 1 ARM64 二进制（约 2.13 MiB .xz）
python3 tools/multicall_box/build_box.py \
  --fetch \
  --applets lan-speed,ddns,home-dns,net-capture,smart-qos \
  --arch arm64 --xz \
  --out /tmp/zteplus-box-arm64

# 3. 复现完整 ARM64 体积矩阵与 Linux 5 进程 PSS 内存对比
python3 tools/multicall_box/build_box.py --fetch --benchmark
```
