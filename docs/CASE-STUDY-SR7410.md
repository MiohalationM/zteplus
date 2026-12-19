# 新机型适配实战案例：中兴问天 BE7200 Pro+（ZXSLC SR7410）

> **对象机型**：中兴问天 BE7200 Pro+（`ZXSLC SR7410`）  
> **实测固件**：`V1.0.0.7B4.8000`  
> **对照基线**：中兴巡天 BE5100（`ZXSLC SR7100`，`V1.0.0.4B8.8000`）  
> **适用读者**：计划为其他中兴原厂固件路由器做 Tier 1 / Tier 2 适配的社区开发者，以及辅助适配的 AI 编程助手。  
> **脱敏说明**：本文所有设备标识、配置示例与指标均已脱敏，不含真实 MAC、SN、SSID、口令或原厂固件文件。

本文记录了将 ZTEPlus 从首发单一机型（BE5100）平滑扩展到第二款硬件差异显著的旗舰机型（BE7200 Pro+）的完整过程，包括**双阶段适配方法、真机踩坑实录、以及由此沉淀出的三层多机型统一架构**。如果你准备适配下一款中兴路由器，建议先通读本文，再配合 [`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md) 动手操作。

---

## 1. 为什么要走「双阶段适配」？

BE7200 Pro+ 与 BE5100 虽然同属中兴自研主控家族，但外围硬件几乎全面换代：

| 维度 | 巡天 BE5100（SR7100 `4B8`） | 问天 BE7200 Pro+（SR7410 `7B4`） |
|---|---|---|
| **SoC / 内核** | `ZX279133`（2×A53 @ 1 GHz，无 ARMv8 AES CE） / Linux `5.4.196` aarch64 | **完全同款** `ZX279133` / Linux `5.4.196` aarch64 |
| **物理内存 / `/Plugin`** | 512 MiB DDR（`MemTotal ~413 MiB`） / 30 MiB | **1024 MiB DDR**（`MemTotal ~663 MiB`） / **42 MiB** |
| **Wi-Fi 方案** | 联发科 **MT7992**（标准 `iw`） | 双高通 **QCN6224**（`qca_ol` / `apstats` / `wlanconfig` + MLO） |
| **有线网口** | 3×1G（`eth0`–`eth2`） | **双 2.5G（`eth0`/`eth1`）+ 三 1G（`eth2`–`eth4`）**，IPoE WAN=`nbif0` |
| **外设与加速上限** | 无 USB；Conntrack `20k` / FFE `40k` | **USB 3.0**；Conntrack **`60k`** / FFE **`120k`** |

面对这类硬件跨度，直接一边移植一边重构极易把问题搅在一起。我们验证最稳妥的节奏是分两阶段推进：

1. **第一阶段（最小可逆移植）**：优先守住「零刷机、严格可逆、不伤 BE5100 基线」，用最小改动跑通 **Tier 1（冷备 → 临时 Telnet → 永久公钥 SSH → 关明文 Telnet → 冷启验收）** 与 **Tier 2（ZTEPlus 安装 → 冷启自启 → 标准卸载零残留还原 → 复装）**。
2. **第二阶段（抽象沉淀与硬件自适应）**：在第一阶段真机稳定后，把硬编码与机型差异提炼为通用运行时探测与驱动抽象层，避免未来每多一款机器就堆 `if model == ...` 分支。

---

## 2. 第一阶段踩坑实录：6 个只有真机才能发现的差异

### 坑 1：共享库路径不同，导致 Dropbear 无法拉起
- **现象**：BE5100 的 32 位用户态将部分共享库放在 `/kmodule/lib`，但 SR7410 根本没有 `/kmodule/lib` 目录，全部共享库都在 `/lib`。
- **修复**：`ZTEPlus-Tool` 部署内置 Dropbear 时统一使用 `--library-path /kmodule/lib:/lib`（见 [`companion/core/workflow/ssh.go`](../companion/core/workflow/ssh.go)），双机型共用零分支。

### 坑 2：高通 QCN6224 下 `iw station dump` 返回空
- **现象**：在联发科 MT7992 上用 `/sbin/iw dev <iface> station dump` 能直接拿到每个无线客户端的字节数、信号与协商速率；但在高通 QCN6224（`qca_ol` 驱动）上该命令虽然退出码为 0，输出却完全为空。
- **真相与修复**：
  - 实时字节数与链速率来自 `/sbin/apstats -v -i <iface> -R`（`Node Level Stats:` 块下的 `Tx Data Bytes` / `Rx Data Bytes` / `Last tx rate`）；
  - 单链 `Ack RSSI chain N: RSSI -XX` 往往比真实聚合信号偏低 6–10 dBm，而 `/sbin/wlanconfig <iface> list sta` 同时提供准确的组合 RSSI（如 `-49 dBm`）与协商模式（如 `IEEE80211_MODE_11BEA_EHT160` → `Wi-Fi 7 · 160MHz`）；
  - 解析 `Ack RSSI chain 1: RSSI -59` 时要注意 `"RSSI"` 在同一行出现了两次，必须成功解析出负整数后再 `break`；
  - 最终在第二阶段抽离为 [`src/zteplus/internal/wifi/wifi.go`](../src/zteplus/internal/wifi/wifi.go)（`MediaTek` / `Qualcomm` / `Auto` 驱动）。

### 坑 3：WAN 逻辑口为 `nbif0` 且混入 `/proc/net/arp`
- **现象**：路由器以 DHCP/IPoE 接入上级路由时，原厂 WAN 逻辑接口名为 `nbif0`（而非传统 `ppp0`/`eth0`），且 `/proc/net/arp` 中出现 `nbif0` 上的上级网关表项，导致其被误识别为局域网终端。
- **修复**：
  - `ParseARP`（[`src/zteplus/internal/stewards/devicepolicy.go`](../src/zteplus/internal/stewards/devicepolicy.go)）显式过滤 `nbif*`、`eth0`、`ppp*`、`nas*`、`wan*`、`tun*` 等非局域网桥接口；
  - `netmon`（[`src/zteplus/internal/stewards/netmon.go`](../src/zteplus/internal/stewards/netmon.go)）在未命中 `ppp*` 时优先探测活跃的 `nbif*` 逻辑 WAN 接口，避免被物理口 `eth0` 遮蔽。

### 坑 4：`/sys/class/net/eth*/speed` 未实现，且物理内存与 `MemTotal` 差 360 MiB
- **现象 A（物理口速率）**：SR7410 的 5 个物理网口（`eth0`–`eth4`）内核驱动未暴露 sysfs `speed` 节点（读取报错），仅提供 `carrier`（`1`/`0`）与 `operstate`。
  - **解法**：从 `/proc/capability/ethernetmac` 读取静态物理速率表（`eth0`/`eth1` `2500Mbps`，`eth2`–`eth4` `1000Mbps`）与 `wan_lport`，再叠加 `/sys/class/net/<iface>/carrier` 拿到实时插拔状态。
- **现象 B（1 GiB 内存仅报 `663 MiB`）**：SR7410 物理 DDR 为 `1024 MiB`，但因双高通 Wi-Fi 7 射频与 NPU 硬件预留了约 `360 MiB`，`/proc/meminfo` 的 `MemTotal` 只有 `~663 MiB`。如果简单按 `MemTotal >= 768 MiB` 划分 Pro 档位，1 GiB 机型会被误降级为 512 MiB 档位！
  - **解法**：`hwprofile.ClassifyTier`（[`src/zteplus/internal/hwprofile/hwprofile.go`](../src/zteplus/internal/hwprofile/hwprofile.go)）优先读取 `/proc/capability/boardtype` 的 `totalram`（`>= 1536M` 为 `ultra`，`>= 768M` 为 `pro`），缺失时再以 `MemTotal >= 600 MiB` 区分 `standard`（BE5100 `~413 MiB`）与 `pro`（BE7200 Pro+ `~663 MiB`）。

### 坑 5：原厂工具路径与精简 BusyBox 差异
- 原厂 `lxcmgr` 与 `dlspeedplugind` 在 SR7410 位于 `/bin/` 而非 `/sbin/`（[`tools/health_check.py`](../tools/health_check.py) 已做双路径兼容）；
- 原厂 `/bin/busybox`（1.17.2）不支持 `sed -E`（改用 `sed -r`）、不支持 `df -h`（改用 `df -k`），默认 `PATH` 下不含 `dd`（只读备份需调用 `/lxc/lxclower/bin/busybox dd`）；
- **安全红线提醒**：切勿在中兴路由器上执行 `cat /proc/zte/ledkey_m/errcount`（该 proc 节点没有 EOF，会无限输出并卡死终端会话）。

### 坑 6：验证了无需劫持 `dlspeed_rt.tar.gz`，原厂 `PluginInfo` 自启同样完全可用
- 社区部分早期教程会通过替换原厂 `dlspeed_rt.tar.gz` 实现固化自启。在 SR7410 `7B4` 上我们实测验证：**零侵入注册 `PluginInfo`（`StartMode=1`）方案完全生效**。
- 冷重启后约 `+74s` 由原厂 `pluginmgr` 在**宿主机根挂载命名空间**与**根 cgroup (`/`)**自动拉起 Dropbear SSH，约 `+90s` 自动拉起 ZTEPlus 控制面与 `meow-rs` 核心；卸载时仅删除 `PluginInfo` 对应行与 `/Plugin/zteplus`，真正做到零系统文件污染、可一键完整复原。

---

## 3. 第二阶段沉淀：面向多机型的三层统一架构

BE7200 Pro+ 的适配让我们提前回答了一个关键架构问题：**未来支持的中兴机型越来越多，应该一机一包，还是统一分发？**

结论是采用 **三层统一架构**，绝不为单一机型分叉二进制或代理核心：

```text
第 1 层：统一静态基座（只按 CPU 架构拆分，绝不按机型拆包）
  ├─ zteplus.xz（单个静态 aarch64 Go 控制面 + 内嵌 Web UI）
  ├─ meow-rs.xz（单个静态 aarch64 Rust 代理核心，零机型分叉）
  └─ ZTEPlus-Tool（内建 DeviceProfile 列表，自动识别 SR7100 / SR7410 / 更多机型）

第 2 层：运行期硬件自探针 + 驱动抽象（内置于 zteplus，启动 < 5ms）
  ├─ internal/hwprofile：探测 RAM / Flash / Conntrack / FFE / 网口 / MLO / USB
  │   └─ 自动分档：standard（512M 主流档）/ pro（1G Pro 档）/ ultra（2G+ 旗舰档）
  ├─ internal/wifi：统一无线抽象（Qualcomm apstats+wlanconfig / MediaTek iw）
  └─ 能力驱动 Web UI：系统页仅在检测到 USB 时展示 USB 卡片，无线详情展示 Wi-Fi 7 规格

第 3 层：按需扩展的 .cpk 插件生态（重功能/外设功能留在核心包外）
  └─ manifest.json 支持可选 min_ram_mb 与 requires_capabilities（如 ["usb", "pro_ram"]）
      └─ BE5100 保持轻量纯净，BE7200 Pro+ 等高配机型按需安装 USB / 2.5G 等扩展插件
```

### 档位自适配资源配额一览

| 资源项 | `standard`（512 MiB 主流档，如 BE5100） | `pro`（1 GiB Pro 档，如 BE7200 Pro+） | `ultra`（2 GiB+ 旗舰档） |
|---|---:|---:|---:|
| 代理核心 cgroup 上限 (`meow-rs`) | `128 MiB`（与基线完全一致） | **`256 MiB`** | `512 MiB` |
| 控制面 Go 软内存上限 (`GOMEMLIMIT`) | `64 MiB` | **`128 MiB`**（实测防 1.5M 去广告热重载 GC 抖动，空载 0 字节开销） | `192 MiB` |
| `.cpk` 插件池内存上限 | `32 MiB` | **`96 MiB`** | `192 MiB` |
| 去广告规则 / 闪存预算 | `80 万条` / `8 MiB` | **`150 万条`** / **`14 MiB`**（4–6 µs 查表，保留 `>14 MiB` `/Plugin` 余量） | `200 万条` / `16 MiB` |
| DNS 缓存条目 / 字节上限 | `8,192` / `4 MiB` | **`24,576`** / **`12 MiB`** | `32,768` / `16 MiB` |
| 本机配置快照上限 | `5 份` / `512 KiB` | **`10 份`** / **`2 MiB`** | `16 份` / `4 MiB` |
| 核心 CPU 亲和性 | 绑核 `CPU1`（实测两机 `NET_RX` 仍偏 `CPU0`） | 绑核 `CPU1` | 绑核 `CPU1` |

> **向后兼容设计**：`ZTEPlus-Tool` 新装配置写入 `core.memory_limit_mb: 0`（自动按档位生效），老版本控制面遇到 `0` 会安全回落 `128 MiB`；而既有安装中保留原默认 `128` / `32` 的 BE7200 Pro+ 用户升级到新版后也会自动释放到 `256` / `96`，同时严格尊重手工调整过的非默认数值。

---

## 3.5 附记：`V1.0.0.7B4.8000 → V1.0.0.8B4.8000` 跨固件升级实测与固件差分

在完成 `7B4` 全链路与 `v1.1` 验收后，我们对同一台 BE7200 Pro+ 执行了官方页面直接升级至 **`V1.0.0.8B4.8000`（2026-12-08）** 的真机实测与离线双版本固件差分，验证结论如下：

- **无痛跨槽自启**：官方 OTA 写入对面 Slot 2（`mtd7`/`mtdblock9`）重启后，独立 `/Plugin` 分区与 `PluginInfo` 自启原样保留，SSH、ZTEPlus、`:9099`、`96 MiB` tmpfs 与 4 项静默升级开关全部无缝续存；旧 `7B4` 签发的 `v1.1` 高权限授权因固件号变化自动失效锁回。
- **分区精简与 `/Plugin` 空间反而增加**：`8B4` 设备树移除了 6 个历史上未挂载的旧内置插件 MTD 节点，`/Plugin` 物理偏移（`0xd600000`）与大小（42 MiB）不变，仅编号由 `mtd18` 变为 `mtd12`（印证代码必须按挂载点/分区名访问而非硬编码 MTD 号）；同时 `dlspeed_rt` 改在内存 `/tmp/dlspeed_rt` 解压，`/Plugin` 余量反增至 `31.4 MiB`。
- **零收紧、全链路再验收**：`8B4` 沿用 `SR7410Key80748010` Type-4 密钥与 `TelnetCfg`/`PortControl`/`NatPtMapping`/`DHCP4sStaticAddr` 结构；真机实测了**纯原厂 Web `config.bin` 上传开 Telnet 并登录 root Shell**、SSH 关 Telnet、重新签发 `8B4` 授权以及 **`restore -tier full` 38 步彻底还原原厂**（端口 `22`/`23`/`9099` 全关、仅 `80` 在线、原厂网络配置完整保留）。
- **面向 `v1.2+` 的新固件红利**：`8B4` 新增完整 `bin/xtables-multi`（首次提供 `iptables-save/restore` 与 `ip6tables-save/restore`）、原生 IPv6 端口放行链（`ip6tables -A fwsvc`）、双 WAN 端口转发字段（`NatPtMapping.Interface`/`AllInterface`）、内核 IPSec/L2TP、USB RNDIS WWAN 与 `ZlinkUpgradeCfg`（默认 `AutoUpgrade=0`），均已记入 [`docs/ROADMAP.md`](ROADMAP.md) 供后续按能力探测逐步吸收。

---

## 4. 给后续新机型适配贡献者的实操建议

1. **先双网隔离再动手**：把目标路由器当二级路由（WAN 接上级路由或先离线测试），开发机通过 USB 热点或另一张网卡保持外网连通，这样路由器重启、切换模式或回滚时不会打断查阅文档与排查。
2. **第一条命令永远是冷备**：任何写入动作前，先用 `ZTEPlus-Tool` 导出原厂 `config.bin` 并验证 `byte_identical=true`，留存在仓库外或 `.gitignore` 忽略目录中，**绝不提交进 Git**。
3. **善用只读探测清单**：除了 [`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md) §2 的基础命令，顺手采集以下 4 条命令就能一次性判断第 2 层能力归属：
   ```sh
   cat /proc/capability/ethernetmac 2>/dev/null || true
   cat /proc/capability/portinfo 2>/dev/null || true
   cat /proc/sys/net/netfilter/nf_conntrack_max /proc/zte/sys/ffe/ffeinfo 2>/dev/null || true
   ls /sbin/iw /sbin/apstats /sbin/wlanconfig /kmodule/lib 2>/dev/null || true
   ```
4. **先合并 Tier 1，再做 Tier 2**：即使暂不适配 Web 控制台，只补充 `DeviceProfile` + 脱敏合成单测并跑通冷重启 SSH 与还原原厂，也是一个高质量的可合并 PR。
5. **验收必测冷重启与标准还原**：热启动通过不等于冷启动通过（挂载命名空间、cgroup 继承、启动时序常在重启后暴露）；只有完整走过 **安装 → 冷启自启 → 标准卸载零残留 → 原厂网络正常**，才算真正完成适配。

---

## 相关文档

- 新机型适配与 PR 规范：[`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md)
- BE7200 Pro+ 硬件与系统档案：[`docs/DEVICE-PROFILE-SR7410.md`](DEVICE-PROFILE-SR7410.md)
- 机型兼容性矩阵：[`docs/COMPATIBILITY.md`](COMPATIBILITY.md)
- AI 编程助手协作规范：[`AGENTS.md`](../AGENTS.md)
