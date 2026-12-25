# 兼容性矩阵

当前公开发行版本为 **`v2.3.1`**（主程序正式版，插件生态与 USB 扩展存储标注 Beta），已登记 **11 款**中兴原厂路由器（其中 10 款完成全链路实机验收，问天 BE7200 Max 已完成装机/运行/重启实测、卸载待补验）。下表的实机标记适用于档案中记录的固件与功能。

| 新增功能 | 首发目标 | 当前证据与后续验证 |
|---|---|---|
| 完整版插件 Beta | ARM64 多插件、热加载、原生 DNS/`REDIRECT`/TUN、市场按机型自动分发与工具箱救援 | 离线单测与 BE5100 真机已验（`lan-speed`/`ddns`/`wireguard`/`home-dns`/`net-capture` 与 `tailscale` 精简版、`cgroup v1`、紧闪存原地升级、TUN/DNS 接管与零残留回落、FFE 完好）；`tailscale` 完整版、`smart-qos`、SR7011 紧凑档与 24h 长时冷启待补测 |
| Lite 插件 Beta | E2631 单槽，ARMv5 软浮点，无 MCP 或硬内存隔离 | 已通过合成安装、升级中断恢复、替换与撤权测试。实际空间、带载和断电恢复待验 |
| Android 纯 Wi-Fi 全流程 | 安装、中断重连、冷备另存、撤权和恢复 | 已通过构建/核心单测及真机还原与全套安装实测；多品牌机型长时后台切屏与撤权待社区补验 |

详见[正式版发布条件](ROADMAP.md)与[复验回执](design/DEVICE-VALIDATION.md)。按机型、固件、宿主构建和插件版本区分历史实测、本版离线结果与本版实机结果。

## 支持级别说明

- **Tier 1（`ZTEPlus-Tool` 独立工具箱）**：支持原厂 `config.bin` 冷备与往返校验、开关局域网 Telnet 与导入纯净备份还原原厂；具备 `/Plugin` 或 `/status` 自启机制的机型还可进一步固化公钥 SSH 与关闭静默升级。对于 `128 MiB` 内存、小 `/Plugin` 或无原厂插件自启守护的机型（如 `ZXSLC SR6001_T`、`ZXHN E2631_T`），严格归入 **`tier1_config`（仅基础工具箱）**，自动拦截不支持的 SSH/面板写入。
- **`ZTEPlus-Lite (Beta)`（`lite_beta`）**：面向无独立 `/Plugin` 分区的 `256 MiB` 内存机型（涵盖 32 位 ARMv5 软浮点 `ZXHN E2631` 与 64 位 ARM64 `ZXSLC SR6110`），提供隔离驻留 `/status/zteplus-lite` 的静态 Dropbear SSH 与轻量增强面板（`0.2.0-beta`：双核解锁、加密 DoT/DoH DNS、全屋通用隐私/恶意/追踪域名过滤与定时自动刷新——ARM64 支持最高 10 万条规则与 4096 缓存、IPv6 DNS 防逃逸、纯 `/proc` WAN 网速/今日流量/FFE 遥测、在线设备列表与 `bypass_macs` 免劫持 / `ZTEPLUS_PAUSED` 一键断网暂停、自定义 Hosts、WOL、原厂 UU 安全暂停开关、离线 `:9099` 控制台及单槽 `.rpkg` 插件 Beta），不含 AI MCP、原厂无线/硬件调优与 `cgroups` 硬隔离。
- **Tier 2（完整 `ZTEPlus` 套件）**：在 Tier 1 基础上完整支持零刷机 `/Plugin` Web 控制台、全屋加密 DNS（DoT/DoH）与通用隐私/恶意/追踪域名过滤、设备管控、家庭实用工具、`.rpkg` 扩展插件（Beta）、原厂硬件调优与 AI MCP（公开纯净合规版不预置任何第三方转发核心）。对于 `256 MiB` RAM 且具备 `/Plugin` 分区的机型（如 `ZXSLC SR7011`），启用 **`Tier 2 紧凑档 · 256M`**（`TierCompact` + Layout 2 Direct-ELF、`GOMEMLIMIT=24MiB`、`cgroup v1` memory `64 MiB`）。

| 机型 | 后台型号 | 固件 | Tier 1 (`ZTEPlus-Tool`) | Tier 2 (`ZTEPlus`) | 说明 |
| --- | --- | --- | :---: | :---: | --- |
| **问天 BE7200 Max** | **ZXSLC SR7420** | **V1.0.0.2B4.8000** | 🟡 冷备与公钥 SSH 已实测 | 🟡 完整版安装、重启自启已实测 | 与 SR7410 共用容器格式，需结合原厂 Web 和 `DevInfo` 识别。1 GiB RAM、4×2.5G 与 1×10G，`/Plugin` 64 MiB。卸载和彻底还原待验，详见 [SR7420 真机档案](devices/SR7420.md) |
| **问天 BE7200 Pro+** | **ZXSLC SR7410** | **V1.0.0.7B4.8000+**（实测 `7B4` / `8B4`） | ✅ **真机验证** | ✅ **真机验证** | 已完成 `7B4` 与 `8B4` 全链路真机验收：Type-4 冷备往返校验、纯原厂 Web 开 Telnet、独立 `PluginInfo` 永久 SSH 与 `:9099` 双冷启自启、`7B4 → 8B4` 官方直连跨槽升级自启、高通 Wi-Fi 7 `wlanconfig`/`apstats` 识别、`96 MiB` tmpfs 及 `standard` / `full` 零残留还原原厂（安装后 `/Plugin` 仍余 `30.6–31.4 MiB`），详见 [`docs/devices/SR7410.md`](devices/SR7410.md) 与 [`docs/devices/CASE-STUDY-SR7410.md`](devices/CASE-STUDY-SR7410.md) |
| **问天 BE6800 Pro+** | **ZXSLC SR7310** | **V1.0.0.4B8.8000+** | ✅ **真机验证** | ✅ **真机验证** | 与 BE5100 同属 4B8 固件族（`ZX279133` + 512 MiB DDR + 128 MiB NAND + MT7992 Wi-Fi 7 + 双 2.5G/三 1G + `/proc/tempsensor`）；已完成 Type-4 冷备往返校验（`SR7110Key80718010`）、纯原厂 Web 开 Telnet、独立 `PluginInfo` 永久 SSH 与 `:9099` / `ZTEPLUS_DNS6_GUARD` 双冷启自启、标准卸载零残留与复装验收（安装后 `/Plugin` 仍余 `17.0 MiB`），详见 [`docs/devices/SR7310.md`](devices/SR7310.md) |
| **星云 MAX** | **ZXSLC SR1010** | **V1.0.0.2B7.8000+** | ✅ **真机验证** | ✅ **真机验证** | 全 2.5G 纯有线弱电箱主路由（`ZX279133` + 512 MiB DDR 空载余 ~301.8 MiB + 128 MiB NAND + **`/Plugin` 40 MiB** + 5×2.5G + USB 3.0 + FFE 3.6.6 `40k`，无内置 Wi-Fi）；**三机零售版联合验收通过**（维护者全 7 阶段闭环 + 社区 PR #14 `@kongjue` + 社区 PR #15 `@wang13434`）：Type-4 冷备往返校验（`SR1010Key05100001`）、纯原厂 Web 开 Telnet、独立 `PluginInfo` 永久 SSH 与 `:9099` 双冷启自启、纯有线 `VirtualCard=1` 与无本地无线栈护栏、Level-3 三表微创写/回滚、USB 3.0（`exfat+noexec`）冷重启自动重挂、100 万规则纯内存压测及 `standard`/`full` 两档零残留彻底还原原厂（安装后 `/Plugin` 仍余 **`27.61–34.88 MiB`**），详见 [`docs/devices/SR1010.md`](devices/SR1010.md) |
| **巡天 BE5100 Pro+** | **ZXSLC SR7110**（主板 `E3710P`） | **V1.0.0.4B8.8000+** | ✅ **真机验证** | ✅ **真机验证** | 与 BE5100 / SR7310 同属 4B8 固件族（`ZX279133` + 512 MiB DDR + 128 MiB NAND + MT7992 Wi-Fi 7 + 双 2.5G/双 1G + `/proc/tempsensor`）；已完成 Type-4 纯净冷备往返校验（实机发现并修复 `plain_size % 16 == 0` 满块补零边界）、纯原厂 Web 开 Telnet、独立 `PluginInfo` 永久 SSH 与 `:9099` / `ZTEPLUS_DNS6_GUARD` 双冷启自启、Level-3 微创写/回滚与 `standard`/`full` 零残留彻底还原原厂（安装后 `/Plugin` 仍余 `20.1 MiB`），详见 [`docs/devices/SR7110.md`](devices/SR7110.md) |
| **巡天 BE5100** | **ZXSLC SR7100** | **V1.0.0.4B8.8000+** | ✅ **真机验证** | ✅ **现行主力** | 首批主力实测基线（512 MiB 标准档位参考机）；已完成带载只读验证、独立 `PluginInfo` 永久 SSH 自启与静默升级闭锁，双槽已同步为 4/4 |
| **巡天 BE3600 Pro** | **ZXSLC SR7011**（`FwDescription: ZXSLC SR7010`） | **V1.0.0.2B4.8000+** | ✅ **真机验证** | ✅ **真机验证**<br /><sub>Tier 2 紧凑档 · 256M</sub> | `ZX279129` 双核 A53 `aarch64` @ 1 GHz（含真硬件 `AES/PMULL/SHA1/SHA2` CE）+ `Linux 6.1.33` + `256 MiB` Winbond RAM（`MemTotal 201.1 MiB`，无 Swap/ZRAM）+ `128 MiB` NAND（`/Plugin` `30 MiB` 总计 / `25.94 MiB` 空余）+ `MT7993` Wi-Fi 7（暴露标准 2 行 `WLANBase`）+ 1×2.5G/3×1G + `FFE v3.6.6`（`20,000` 流）；已完成全链路真机验收：Type-4 往返校验（`SR7010Key80718010`）、精简 `BusyBox v1.17.2` 免降级校验与静态 `aarch64-linux-musl` Dropbear 2026.94（含 `musl libc` MIT）+ `QDCfg` 离线自启（保护 `/Plugin/ybb/`；路由模式有效，桥接模式跳过）、Layout 2 Direct-ELF 安装（`/Plugin` 仍余 `11.56 MiB`）、离线冷启 `60.6s` 全自动就绪（`cgroup v1` `64 MiB` 硬限）及 `standard` / `full + config.bin` 两档零残留彻底还原原厂，详见 [`docs/devices/SR7011.md`](devices/SR7011.md) |
| **巡天 AX3000 Pro+** | **ZXSLC SR6110** | **V1.0.0.5B7.8000+** | ✅ **真机验证（`lite_beta`）**<br /><sub>冷备 / 开关 Telnet / 静态 ARM64 持久 SSH / 还原</sub> | 🧪 **`ZTEPlus-Lite (ARM64 Beta)`**<br /><sub>✅ 真机验证</sub> | Wi-Fi 6 双 2.5G + 双 1G 机型（`ZX279133` 双核 `aarch64` @ 1 GHz + `Linux 5.4.196` + `256 MiB` DDR + `128 MiB` NAND 18 分区全 `0` 坏块 + `MT7916` Wi-Fi 6 + `FFE 3.6.6` `12,288` 流，无独立 `/Plugin` 分区与 `PluginInfo`）；已完成全链路真机验收：`SR6110Key80618010` 往返校验、内置静态 ARM64 Dropbear 2026.94 + `owdpts` 持久 SSH（`t=61s` 冷启自启，关 `:23` 与 5 项静默升级）、`ZTEPlus-Lite ARM64`（`1.52 MiB`，装后 `/status` 余 **`2.80–2.82 MiB`**，常驻 **`VmRSS 7.61 MiB`**，双核解锁 `0-1`，在线 `:1055` DNS **`8,327.9 QPS`**，`t=133s` 冷启双自启）及 `standard` / `full + config.bin` 两档零残留彻底还原原厂。**诚实边界**：受无 `/Plugin` 分区与 256 MiB 内存限制，不含 AI MCP 与原厂无线/FFE 调优。详见 [`docs/devices/SR6110.md`](devices/SR6110.md) |
| **巡天 AX3000** | **ZXHN E2631**（主板 `E1630`） | **V1.0.0.7B6.8000+**（实测 `7B6` / `8B8`） | ✅ **真机验证（`lite_beta`）**<br /><sub>冷备 / 开关 Telnet / 静态 ARMv5 持久 SSH / 还原</sub> | 🧪 **`ZTEPlus-Lite (Beta)`**<br /><sub>✅ 真机验证</sub> | Wi-Fi 6 代际平台（32 位 `armv7l` 软浮点 `ZX279128S` 无 VFP/NEON + `256 MiB` DDR + `Linux 4.1.25` 无 `cgroups` + uClibc `0.9.33.2` + 无独立 `/Plugin` 分区与 `PluginInfo`）；已完成 `7B6` 与 `8B8` 双版本全链路实测：`E2631Key13515211` 往返校验、免重启关断 `:23`、`/status/zteplus-lite/ssh` 静态 Dropbear（`musl libc` MIT）、`ZTEPlus-Lite`（安装后 `/status` 余 `2.76 MiB`；双核解锁、1970 时钟护栏、严格无 `'unsafe-inline'` CSP、DoT/DoH DNS、纯 `/proc` 网速与 FFE 遥测、在线设备 + `bypass_macs` / 一键暂停、定时自动刷新广告规则、Hosts、WOL、UU 安全暂停开关）及两档零残留还原。**诚实边界**：不支持 AI MCP、原厂无线与 FFE 调优及 `cgroups` 硬隔离。详见 [`docs/devices/E2631.md`](devices/E2631.md) |
| **巡天青春版 AX1500** | **ZXSLC SR6001_T**（主板 `SR6001T`） | **V1.0.0.4B3.8000+** | ✅ **真机验证（`tier1_config`）**<br /><sub>仅冷备 / 开关 Telnet / 纯净配置还原（无持久 SSH）</sub> | ❌ **不支持**<br /><sub>128M RAM / 4M `/Plugin` / 无自启守护</sub> | 入门级 Wi-Fi 6 平台（`ZX279128R/S` 双核 32 位 `armv7l` 软浮点 + `Linux 4.1.25` + `128 MiB` DDR 空载仅余 `31–34 MiB` + `64 MiB` SPI-NAND `0` 坏块，`/Plugin` 仅 `4 MiB` / 空载余 `3.60 MiB` + Realtek `RTL8192FR`/`RTL8832BR` + 4×1GbE + `FFE 3.6.6` `13,648` 流）；已完成全链路 Tier 1 实测：`SR6001Key80608001` 字节级往返校验、纯原厂 Web 开关局域网 Telnet（自动识别非 root `uid=500` 受限权限并回退 `config.bin` 重启彻底关闭 `:23`）、`SetupSSH`/`InstallZTEPlus`/`RestoreStandard` 预检 fail-closed 拦阻及纯净 `config.bin` 彻底还原原厂。**诚实边界**：受 `128 MiB` 内存、`4 MiB` `/Plugin`、无插件自启守护及受限 `uid=500` Telnet 限制，不支持持久 SSH、ZTEPlus 完整版与 ZTEPlus-Lite。详见 [`docs/devices/SR6001T.md`](devices/SR6001T.md) |
| **巡天 AX3000T** | **ZXHN E2631_T**（主板 `E2631T`） | **V1.0.0.8B6.8000+** | ✅ **真机验证（`tier1_config`）**<br /><sub>仅冷备 / 开关 Telnet / 纯净配置还原（无持久 SSH）</sub> | ❌ **不支持**<br /><sub>128M RAM / 4M `/Plugin` / 无自启守护</sub> | 入门级 Wi-Fi 6 AX3000 平台（`ZX279128R/S` 双核 32 位 `armv7l` 软浮点 + `Linux 4.1.25` 无 `cgroups`/`VFP`/`TPROXY` + `128 MiB` DDR `MemTotal 97.1 MiB` / 空载仅余 `31.9 MiB` + `64 MiB` SPI-NAND `0` 坏块，`/Plugin` 仅 `4 MiB` / 空载余 `3.56 MiB` + `mt7916` `5.34 MiB` + 4×1GbE + `FFE 3.6.6` `12,400` 流）；已完成全链路 Tier 1 实测：`E2631Key80268031` 字节级往返校验、纯原厂 Web 开启局域网 Telnet、经 `uid=0(root)` `4–5s` 免重启即时关闭 `:23`、`SetupSSH`/`InstallZTEPlus`/`RestoreStandard` 预检 fail-closed 拦阻及纯净 `config.bin` 彻底还原原厂。**诚实边界**：与 `ZXHN E2631` 不同，受 `128 MiB` 内存、`4 MiB` `/Plugin` 及无 `owdplugind` 插件自启守护限制，不支持持久 SSH、ZTEPlus 完整版与 ZTEPlus-Lite。详见 [`docs/devices/E2631T.md`](devices/E2631T.md) |
| 晴天 BE5100 Pro+ | ZXSLC SR7115 | V1.0.0.3B7 / 4B8+ | 🟡 同平台推断 | ⚪ 待实测 | 同一 CSP 固件族、同系 Type-4 密钥前缀；欢迎提交实测 PR |
| 巡天 BE5100 | ZXSLC SR7100 | V1.0.0.3B7.8000 | ✅ 历史基线 | ⚪ 已停止维护 | 早期研究基线（备份/SSH/基准已实测）；Phase 1 聚焦 4B8+，不再维护旧代兼容 |
| 其他 ZTE CSP 4B8+ 机型 | — | 4B8+ | ⚪ 欢迎提交 PR | ⚪ 欢迎提交 PR | 可通过 `companion/core/ztecfg/profile.go` 的 `DeviceProfile` 扩展，详见 [`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md) |

图例：✅ 本项目真机验证 · 🔵 他人真机验证（引用） · 🟡 部分实测或同平台推断（见各行说明） · ⚪ 未评估 / 待社区 PR

> **想为自己的中兴路由器提交适配（欢迎人工或 AI 辅助）？**
> 完整 PR 规范、数据采集命令与真机验收清单见 **[`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md)**、**[`AGENTS.md`](../AGENTS.md)** 与 **[`CONTRIBUTING.md`](../CONTRIBUTING.md)**；不熟悉开发也可直接提交 [机型适配申请 Issue](../.github/ISSUE_TEMPLATE/device_adaptation.yml)。

## 固件兼容性注意

* 本次 `3B7 → 4B8` OTA 实测保留 `/Plugin` 与 `TelnetCfg`（Telnet 口令未被重置）；`ssh32/`、host key 与 `.orig` 备份完整。**不要假设每次 OTA 都保留**，升级前必须备份。
* 4B8 已删除旧 `owdplugind`，旧 `/Plugin/owdpts/start.sh` 的 ssh32 hook 不再自动执行；已真机验证 4B8 官方独立 `PluginInfo`（`StartMode=1`）+ `/Plugin/apps/ssh32/` 冷启动 `boot+45.1s` 自动拉起宿主 SSH，零改动原厂插件。
* 4B8 升级稳定后 `cspd` 的 `syn_version` 会自动将备份槽同步为 `4B8.8000`（实测双槽 `serial=4/4`）；历史 `3B7.8000` 全片 MTD 与官方包保留于本地离线冷备。
* 4B8 的 `PluginInfo` / `LXCInfo` 是真实表名，`DEV.PluginInfo` / `DEV.LXCInfo1` 只是 ViewName；`DLSPEEDPLUGIN.Enable=0` 不代表 `dlspeedplugind` 未运行。
* 升级后务必重新跑 `tools/verify_backup.py --live` 与 `tools/health_check.py --live`；后者在 4B8 完成永久 SSH 自启与静默升级闭锁后实测 `PASS=6 WARN=2 FAIL=0 INFO=1, exit=0`，零写入 `/Plugin`（`8156 → 8156 KiB`）。
* 4B8 `/Plugin` 部署独立 SSH 后实测约 **22.0 MiB** 可用；Phase 1 配合 ROM `BusyBox 1.35.0` 的 `xz (dict=4 MiB)` 压缩后空间充裕，但仍强守 `≥2.5 MiB` JFFS2 GC 红线。
* 配置容器 Type-4 在 4B8 仍 100% 兼容（`tools/zte_cfg.py` 无需调整）；密钥派生随平台/型号变化。
* BE7200 Pro+ 实测 `V1.0.0.7B4.8000 → V1.0.0.8B4.8000` 官方 OTA 切槽（Slot 1 `mtdblock8` → Slot 2 `mtdblock9`）完整保留独立 `/Plugin`（42 MiB，分区编号因精简 6 个未挂载旧插件 MTD 从 `mtd18` 变为 `mtd12`）与 `PluginInfo` 自启，SSH、ZTEPlus 与 4 项静默升级闭锁无缝续存，且 `8B4` 沿用 `SR7410Key80748010` 密钥、纯原厂 Web 开 Telnet 与 `full` 彻底还原均已真机验证通过。
* BE3600 Pro（`ZXSLC SR7011`，`V1.0.0.2B4.8000`）无 `PluginInfo`/`LXCInfo`，采用 `QDCfg.QdUUplugindEnable=1` + `/Plugin/uu.conf (v99.0.0)` + `/Plugin/uuplugin` 离线自启与 Layout 2 Direct-ELF 紧凑档（`256 MiB` RAM）；反汇编 `libcfapi.so:IsBridgeMode()` 证实原厂 `uuplugind` 仅在 `WANCIP`/`WANCPPP` 存在 `Bridge` 行时跳过自启（默认路由模式下 `MultiAPCfg.Mode=2, Enable=0` 属于正常路由模式），部署前严禁触碰原厂 `/Plugin/ybb/`；若已存在原厂网易 UU 加速器 `/Plugin/uuplugin`，默认只读保护并拒绝覆盖，也支持在 `ZTEPlus-Tool` 显式勾选 **「与原厂 UU 加速器链式共存（Beta）」**（CLI `--chain-stock-uu`）安全备份原厂文件、链式拉起并在彻底还原时自动恢复原厂 UU，详见 [`docs/devices/SR7011.md`](devices/SR7011.md)。
* 如未部署独立 `/Plugin/apps/ssh32/` 自启，重启后不会自动恢复 22；Telnet 23 仍保持开启作为兜底入口。

## 跨平台工具箱（`ZTEPlus-Tool`）与 CLI 宿主机兼容性

> **验证透明度说明**：路由器本体、Windows (`amd64`) 与 macOS (Apple Silicon `arm64`) 端 `ZTEPlus-Tool` 已实机验证；macOS (`amd64`) / Linux / Android 已通过 CI 自动构建与核心单测，欢迎实机测试反馈。

| 平台 | 支持系统版本（基线依据） | 架构 | 交付形态 | 验证状态 | 说明 |
| --- | --- | --- | --- | :---: | --- |
| **Windows** | **Windows 10（1607+） / Windows 11**（含 Server 2016+；Go 1.26 不支持 Win7/8/8.1） | `x86_64` (`amd64`) | `ZTEPlus-Tool-windows-amd64.exe` | ✅ 实机验证 | 单文件绿色版（约 8 MiB），内嵌 MIT Dropbear 2026.94，无需安装 Python/Node/管理员权限，优先以 Edge/Chrome `--app=` 独立窗口启动 |
| **macOS** | **macOS 12（Monterey）及以上**（含 macOS 13–15 / 26 / 27；Go 1.26 最低要求 macOS 12） | Apple Silicon (`arm64`) / Intel (`amd64`) | `ZTEPlus-Tool-darwin-{arm64,amd64}.zip` | ✅ 实机验证（`arm64`）<br />🧪 CI 构建（`amd64`） | 解压为 `ZTEPlus-Tool-macOS/` 文件夹（含 `启动 ZTEPlus 工具箱.command`、`使用说明.txt` 与内嵌 Dropbear 2026.94 + `musl libc` 的 `zteplus-tool`）；社区版未经公证，运行前请对照 `SHA256SUMS.txt` 校验 `shasum -a 256` 并在「系统设置 → 隐私与安全性」单独允许该工具（无需对目录递归清除属性） |
| **Linux** | **Linux Kernel 3.2 及以上**（任意主流发行版，不依赖 glibc；不支持 WSL 1） | `x86_64` (`amd64`) / `ARM64` (`arm64`) | `ZTEPlus-Tool-linux-{amd64,arm64}` | 🧪 CI 构建 & 核心单测（Preview） | 完全静态二进制（`CGO_ENABLED=0`，内嵌 Dropbear 2026.94 + `musl libc`），桌面 GUI 可选 `xdg-open`/`zenity`，`--cli` 无头模式零图形依赖 |
| **Android** | **Android 8.0（API 26）及以上**（`targetSdk 35` / Android 15+） | `arm64-v8a`（64 位 ARM，不含 32 位 `armeabi-v7a`） | `ZTEPlus-Tool-android-arm64.apk` | ✅ 还原/安装实测<br />🧪 全流程持续补验 | 侧载 APK（内嵌 Dropbear 2026.94 + `musl libc`），支持 Wi-Fi 进程绑定、前台保活、应用内冷备库与 SAF 文件选择/另存导出 |
| **iOS** | — | — | ❌ 不支持 | — | 面向局域网原厂 Telnet/SSH 引导与离线文件刷写，不做 iOS 构建或 App Store 适配 |
| **Python 工具（`tools/`）** | Windows 10+ / macOS 12+ / Linux + **Python 3.10+** | 跨架构 | 离线/只读脚本（零 pip 依赖） | ✅ CI 单测 + 实机验证 | 收敛为无状态离线核验（`zte_cfg.py` / `test_profile_contract.py` / `verify_rpkg.py`）与只读巡检（`backup.py` / `verify_backup.py` / `health_check.py`），安装与恢复统一使用 `ZTEPlus-Tool` |

> 四端工具箱 `ZTEPlus-Tool` 的下载、独立使用场景、CLI 子命令（含 `zteplus-tool ctl` / `mcp`）与离线打包方式详见 [`companion/README.md`](../companion/README.md)。
