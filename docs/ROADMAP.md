# ZTEPlus 路线图

> **当前里程碑：ZTEPlus `v1.1.0` 正式版已发布**（完整发布说明见 [`docs/versions/v1.1.0.md`](versions/v1.1.0.md)，历史基线见 [`v1.0.0`](versions/v1.0.0.md)）。
>
> ZTEPlus 聚焦中兴原厂 `V1.0.0.4B8.8000+` 路由器的零刷机开源增强（GPL-3.0）。完整架构见 [`docs/ARCHITECTURE-DESIGN.md`](ARCHITECTURE-DESIGN.md)、[`docs/PLUGIN-DESIGN.md`](PLUGIN-DESIGN.md) 与 [`docs/COMPANION-ARCHITECTURE.md`](COMPANION-ARCHITECTURE.md)。

---

## 1. `v1.0.0` 已达成能力

ZTEPlus `v1.0.0` 已在 **中兴巡天 BE5100（ZXSLC SR7100，`V1.0.0.4B8.8000`）** 与 **Windows 端 `ZTEPlus-Tool`** 完成全功能真机验收（macOS / Linux / Android 端已完成 CI 自动构建与核心竞态单测）：

### 1.1 路由器端控制面、数据面与 Web 控制台（`src/zteplus/` + `web/`）
- **零刷机单文件 Go 控制面**：纯标准库零第三方依赖（`zteplus.xz ≈ 3.33 MiB`，CRC32 xz），内嵌离线 Preact + Vite 控制台（gzip `≈ 191 KiB`，最大单 JS `≈ 69 KiB`，零外链请求）；运行期全部解压至 `64 MiB tmpfs`，日常零闪存写入，强守 `/Plugin ≥ 2.5 MiB` JFFS2 GC 底线。
- **高性能代理核心与原地热重载**：默认采用自编译无 SQLite 的 Rust 核心 **`meow-rs` 0.31.1**（`4.85 MiB xz` / `12.88 MiB` RSS / CPU1 绑核 / 128 MiB cgroup v1 隔离，保留 `mihomo-lite` 为 `CoreDriver` 第二实现）；保持原厂 `ip_forward=0` 与 FFE 硬件转发，规则、DNS、代理链与规则集变更通过原地热重载 **20–50 ms** 生效。
- **代理与 DNS / 去广告 / 内网 Hosts 彻底解耦**：即使关闭代理（`bypass` / `explicit` 模式、零 `meow-rs` 进程），`:1054` 真 IP DNS 引擎、去广告与内网 Hosts 仍可独立生效，完整保留原厂 FFE 硬件直连。
- **80 万级零指针压缩去广告引擎（`dnsguard`）**：支持 **16 个规则槽位**、**17 套内置精选预设**与 **3 套一键组合包**（`minimal` / `balanced` / `strong`），采用反向标签前端编码零指针紧凑内存结构（800k 域名约 `9.1 MiB` 堆内存、零 GC 指针、零中断原子重载），支持全局自动刷新、一键撤销、域名反查与多档暂停。
- **39 上游 DNS 优选与自动巡检**：支持最多 12 上游 / 256 内网 Hosts / 8192 LRU 缓存，内置 39 个实测预设（含 `+.` 子域名经代理转发的远端加密 DNS）与定时自动巡检测速、迟滞防抖自动切换（状态仅驻留 tmpfs）。
- **分流规则库与代理链**：核心 3 组 `.mrs`（`china-ip` / `china-domain` / `gfw`，三镜像自动更新）+ 最多 **16 个**场景/自定义 `.mrs` 规则集（含 8 个内置场景预设，支持按规则集独立绑定出口）；内置 Apple / Microsoft / Steam 策略、多源订阅、双源下载测速与 4 槽双跳代理链。
- **按设备控制与家庭管家**：基于 `-m mac` 的 4 角色策略（智能分流 / 仅去广告真 IP 直连 / 纯净直连与 UU 共存 / 全局代理）、设备独立出口与定时暂停上网、24h 实时流量与 PCDN 异常上传预警、防蹭网多渠道推送、Home Assistant 桥接、IPv6 后缀放行墙、网络唤醒（WOL）、SideStore `10.7.0.1` 局域网回环反射器、`.cpk` 插件框架与按需抓包 `netcap`。
- **本机快照、可选口令便携备份与只读试用自升级**：
  - 路由器内置 **5 槽位 / 512 KiB** 配置快照（`/api/v1/system/snapshots`，支持锁定 `baseline` 与一键热恢复）；
  - 便携导出支持留空明文 `ZTEP0` 或任意长度口令加密 `ZTEP1`（`.zteplus`）；
  - 自升级支持 `zteplus.xz` 内嵌 **80 字节 `ZTEPSIG1` Ed25519 签名尾标**、**1× 零拷贝硬链接（`.prev`）** 与 **35 秒集中式只读试用期**（未确认前写操作返回 `HTTP 423 update_pending_readonly`，30 秒内早退自动回退，满 35 秒自动确认）。

### 1.2 可独立使用的四端工具箱与开箱安装（`companion/` + `tools/`）
- **`ZTEPlus-Tool`** 覆盖 **Windows (`amd64`) / macOS (`arm64`/`amd64` `.zip`) / Linux (`amd64`/`arm64`) / Android (`arm64` APK)**，不含 iOS；内嵌 MIT **Dropbear 2026.94** 离线 SSH 引导、应用内原厂冷备库管理（Android 支持 SAF 导出）与 `standard`/`full` 两档可逆复原。
- GitHub Releases 自动并发构建 17 个发布产物（含 `zteplus.xz` 与从锁定提交自动编译的 `meow-rs.xz`，同步写入 `manifest.json`），联网即可一键完成下载、校验与安装；同时保留零 pip 依赖的 PC 侧 Python CLI 工具链（`tools/`）。

### 1.3 AI 调试与运维生态（29 路由器工具 + 5 工具箱本地工具）
- 路由器原生 Streamable HTTP MCP 服务端（`/api/v1/mcp`，独立 Bearer 令牌、逐工具禁用与调用审计），提供 **29 个路由器工具**（18 只读 + 11 可控写，含 `config_backups_list` / `config_backup` 与支持 `auto_backup=true` 的声明式 `config_push`）、3 个资源与 3 个提示词。
- 工具箱内置 `zteplus-tool ctl` 命令行客户端与 `zteplus-tool mcp` Stdio 桥接（额外暴露 **5 个本地工具**：`companion_backups_list` / `companion_inspect` / `companion_backup_stock` / `companion_install` / `companion_restore_stock`），配套 AI 运维技能手册 [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md)。

---

## 2. 演进里程碑回顾

| 阶段 | 核心交付 | 状态 |
|---|---|---|
| **v0.1** | 设备备份/校验/只读体检工具链（Type-4 配置容器往返编解码、`/Plugin` 备份校验、静默升级开关与暴露面巡检） | ✅ 已完成 |
| **v0.2** | `4B8+` 零刷机控制面与数据面底座（`meow-rs` 透明分流、首崩秒退原厂直连、单层 cgroup 隔离、分角色真 IP 去广告与基础 Web 控制台） | ✅ 已完成 |
| **v0.3** | 五大家庭管家与按设备精细控制（MAC 4 角色可视化管理、实时流量与 PCDN 预警、防蹭网多渠道推送、Home Assistant 桥接、原厂 UU/玩辰共存） | ✅ 已完成 |
| **v0.4** | `.cpk` 插件平台与扩展模板（`manifest.json` + `ui-schema.json` + 五道自动门禁、WireGuard / Socat / HTTP 网关 / iPerf3 插件模板、IPv6 后缀墙与 WOL） | ✅ 已完成 |
| **v1.0.0** | 消费级公开正式版（代理与 DNS/去广告解耦、80 万级零指针去广告、39 上游自动巡检、3+16 `.mrs` 规则库与热重载、本机快照与可选口令备份、SideStore、内嵌验签与 35 秒只读试用自升级、四端 `ZTEPlus-Tool` 与 29+5 MCP 生态） | ✅ **已发布** |
| **v1.1.0** | 多机型三层能力架构 + **问天 BE7200 Pro+（`ZXSLC SR7410`，`7B4`/`8B4`）**完整双阶段适配 + **38+6 MCP 原厂底层联合调优**（真实备份门禁、双端免责确认、两阶段射频就绪自动回滚、`:9099` 失联急救卡与异地 SSH 救援） | ✅ **已发布** |

> 家庭分流与去广告日常配置步骤见 [`docs/INSTALL-AND-RESTORE.md#家庭分流与去广告`](INSTALL-AND-RESTORE.md#家庭分流与去广告)。

---

## 3. 后续规划（`v1.1` 已验收与 `v1.2+` 社区路线图）

> **产品克制原则**：坚持零刷机、轻量、零日常闪存磨损与家庭主路由绝对稳定。主控制面只吸收能解决真实高频痛点、且不增加心智与资源负担的能力；离线下载、容器、复杂多拨等重型需求不塞入主程序，留给可选 `.cpk` 插件生态按需扩展。

### 3.1 `v1.1.0` 已发布能力（双版本真机验收通过）

| 模块 | 核心交付与真机验收状态 |
|---|---|
| **高级 MCP 原厂底层联合调优与双端联动** | ✅ **BE7200 Pro+ 真机全闭环通过**：扩展至 **38 路由器工具 + 6 工具箱本地工具**（三层权限隔离）：3 项零风险原厂只读遥测 + 6 项受控底层调优（支持 TR-181 `NatPtMapping` 与旧 `FWPM` 自动识别、永久禁止裸 Shell/密码/宽带凭据/管理口映射/只读分区）；`ZTEPlus-Tool` 强制核验同机型同固件真实 `config.bin` 备份并经风险免责确认后签发授权，面板首次开启同样二次免责确认、确认保存后静默不打扰；Wi-Fi 调优具备 5 秒宽限 + `g_bConfigPidIdle` 空闲与射频就绪探测的两阶段零参数自动回滚；`:9099` 失联时工具箱首页自动浮出急救卡，且实测 `:9099` 关闭状态下仍可通过 `ZTEPlus-Tool` GUI/CLI/`zteplus-tool mcp`（`companion_rollback_stock_tuning`）经 SSH 一键拉回原厂基线。详见 [`docs/MCP-STOCK-TUNING-DESIGN.md`](MCP-STOCK-TUNING-DESIGN.md) |
| **中兴问天 BE7200 Pro+ 完整适配与多机型能力架构** | ✅ **BE7200 Pro+（ZXSLC SR7410 / `V1.0.0.7B4.8000` 与 `V1.0.0.8B4.8000`）Tier 1 + Tier 2 真机全闭环通过**：完成三层多机型能力架构（`internal/hwprofile` `standard`/`pro`/`ultra` 自适应配额、1 GiB 机型经满载压测标定释放 `256 MiB` 核心 / `128 MiB` Go 软上限 / `96 MiB` tmpfs / `150 万条` 去广告 / `24,576` DNS 缓存 / `10` 份快照、`internal/wifi` 高通/联发科统一驱动与 Wi-Fi 7 规格识别、能力驱动 Web UI、`.cpk` 硬件门禁）；完成新版 `ZTEPlus-Tool` 在 `7B4` 与 `8B4` 上的纯原厂开 Telnet、零基础开箱、跨版本官方直连升级自启、标准卸载、彻底还原原厂与重启自启全链路真机验收。详见 [`docs/CASE-STUDY-SR7410.md`](CASE-STUDY-SR7410.md) |

### 3.2 `v1.2+` 规划事项（按优先级推进）

| 优先级 | 计划事项 | 目标与验收口径 |
|---:|---|---|
| 1 | **单设备可视化分流与排障诊断** | 点开某台设备即可直观查看近期域名走直连、代理还是命中去广告拦截及实际出口，配合 AI MCP 快速定位「为什么打不开」；仅查看时按需读取、按设备限量驻留内存，零闪存写入 |
| 2 | **原厂固件升级后一键续接向导** | 用户升级中兴官方新固件（如 BE7200 Pro+ `7B4 → 8B4`）后，打开 `ZTEPlus-Tool` 一步完成新版固件冷备、检查/恢复 `PluginInfo` 自启与授权续接，保留既有分流与去广告配置 |
| 3 | **`.cpk` 标准化事件钩子与小闪存精简档（按需）** | 为 `.cpk` 插件提供标准轻量生命周期/事件钩子（如 `on_wan_up` / `on_device_online` / `on_firewall_reload`），降低社区开发门槛；待社区接入 `/Plugin` 极小（8–12 MiB）机型 PR 时按需提供纯 DNS/去广告无代理精简安装档 |
| 4 | **节点稳定性评分与选路** | 复用现有探活记录成功率、延迟中位数与连续失败次数，优先选择稳定节点，限制并发探测，避免后台大流量测速与闪存磨损 |
| 5 | **规则更新差异预览与版本回退** | 规则集与去广告列表更新前后展示域名增删差异，下载异常/空列表/超限时自动保持旧规则并支持一键恢复上一版 |
| 6 | **多机型适配提效与固件新特性吸收** | 在 `ZTEPlus-Tool` 新增「一键导出脱敏机型体检包（`zteplus-tool probe`）」（自动只读采集并抹掉 SN/MAC/密码/公网 IP，一键贴进 Issue 或喂给 AI），并增加 `profile.go` 与 `tools/zte_cfg.py` 密钥一致性离线校验，持续扩大 Tier 1/2 机型矩阵；按能力探测吸收 `8B4+` 新增的 `xtables-multi`（`iptables-save/restore`）、IPv6 `fwsvc` 共存、双 WAN `NatPtMapping` 与 `ZlinkUpgradeCfg` 巡检，并持续收集 macOS/Linux/Android 实机反馈 |
| 7 | **IPv6 双栈分流探索** | 先在独立测试设备验证 IPv6 DNS、TCP/UDP、故障回退与原厂 FFE 共存表现，再决定是否开放按设备启用（当前混合模式 IPv6 保持原厂直连） |

### 3.3 远期 Phase 2 探索（独立安全门禁）
- **Phase 2A（零刷机过渡）**：探索 4B8 独立 LXC 容器工作区，在不触碰只读 rootfs 的前提下运行现代 Linux 工具链。
- **Phase 2B（深度定制固件）**：在具备串口救砖、二级 U-Boot TFTP 与全片冷备门禁的前提下，跟进社区 ZX279133 主线内核与 OpenWrt/ImmortalWrt 演进。

---

## 4. 版本发布质量清单

每个正式版本均满足以下交付要求：
1. 完整对应源码与可复现构建说明（[`SOURCE-OFFER.md`](../SOURCE-OFFER.md) 与 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)）；
2. 全平台发布产物及 SHA-256 校验文件（含 `manifest.json` 与内嵌 Ed25519 签名）；
3. 安装、升级、回退与两档复原指南（[`docs/INSTALL-AND-RESTORE.md`](INSTALL-AND-RESTORE.md)）；
4. 设备与宿主机兼容性矩阵（[`docs/COMPATIBILITY.md`](COMPATIBILITY.md)）；
5. 发行说明与已知边界清单（[`docs/versions/`](versions/v1.0.0.md)）。
