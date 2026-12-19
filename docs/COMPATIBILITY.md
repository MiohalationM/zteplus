# 兼容性矩阵

## 支持级别说明

- **Tier 1（`ZTEPlus-Tool` 独立工具箱）**：支持原厂 `config.bin` 冷备与往返校验、开关 Telnet、一键固化公钥 SSH（Dropbear）与关闭静默升级，无需安装 ZTEPlus 面板。
- **Tier 2（完整 `ZTEPlus` 套件）**：在 Tier 1 基础上完整支持零刷机 `/Plugin` Web 控制台、加密 DNS / 去广告、自定义分流、实用工具与 AI MCP。

| 机型 | 后台型号 | 固件 | Tier 1 (`ZTEPlus-Tool`) | Tier 2 (`ZTEPlus`) | 说明 |
| --- | --- | --- | :---: | :---: | --- |
| 巡天 BE5100 | ZXSLC SR7100 | V1.0.0.3B7.8000 | ✅ 历史基线 | ⚪ 已停止维护 | 早期研究基线（备份/SSH/基准已实测）；Phase 1 聚焦 4B8+，不再维护旧代兼容 |
| **巡天 BE5100** | **ZXSLC SR7100** | **V1.0.0.4B8.8000+** | ✅ **真机验证** | ✅ **现行主力** | 首批主力实测基线（512 MiB 标准档位参考机）；已完成带载只读验证、独立 `PluginInfo` 永久 SSH 自启与静默升级闭锁，双槽已同步为 4/4 |
| 巡天/晴天 BE5100 Pro+ | ZXSLC SR7110 / SR7115 | V1.0.0.3B7 / 4B8+ | 🟡 同平台推断 | ⚪ 待实测 | 同一 CSP 固件族、同一 Type-4 密钥前缀；欢迎提交实测 PR |
| **问天 BE7200 Pro+** | **ZXSLC SR7410** | **V1.0.0.7B4.8000+**（实测 `7B4` / `8B4`） | ✅ **真机验证** | ✅ **真机验证** | 已完成 `7B4` 与 `8B4` 全链路真机验收：Type-4 冷备往返校验、纯原厂 Web 开 Telnet、独立 `PluginInfo` 永久 SSH 与 `:9099` / `meow-rs` 双冷启自启、`7B4 → 8B4` 官方直连跨槽升级自启、高通 Wi-Fi 7 `wlanconfig`/`apstats` 识别、`96 MiB` tmpfs 及 `standard` / `full` 零残留还原原厂（安装后 `/Plugin` 仍余 `30.6–31.4 MiB`），详见 [`docs/DEVICE-PROFILE-SR7410.md`](DEVICE-PROFILE-SR7410.md) 与 [`docs/CASE-STUDY-SR7410.md`](CASE-STUDY-SR7410.md) |
| 问天 BE7200 MAX | ZXSLC SR7420 | V1.0.0.2B4.8000 | 🔵 上游已验 | ⚪ 待评估 | 社区项目已验证 4 字段改法（mouzhi/zte-sr7420-telnet），欢迎按规范提交 Tier 1 PR |
| 其他 ZTE CSP 4B8+ 机型 | — | 4B8+ | ⚪ 欢迎提交 PR | ⚪ 欢迎提交 PR | 可通过 `companion/core/ztecfg/profile.go` 的 `DeviceProfile` 扩展，详见 [`docs/DEVICE-ADAPTATION.md`](DEVICE-ADAPTATION.md) |

图例：✅ 本项目真机验证 · 🔵 他人真机验证（引用） · 🟡 同平台推断 · ⚪ 未评估 / 待社区 PR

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
* 如未部署独立 `/Plugin/apps/ssh32/` 自启，重启后不会自动恢复 22；Telnet 23 仍保持开启作为兜底入口。

## 跨平台工具箱（`ZTEPlus-Tool`）与 CLI 宿主机兼容性

> **验证透明度说明**：路由器本体、Windows (`amd64`) 与 macOS (Apple Silicon `arm64`) 端 `ZTEPlus-Tool` 已实机验证；macOS (`amd64`) / Linux / Android 已通过 CI 自动构建与核心单测，欢迎实机测试反馈。

| 平台 | 支持系统版本（基线依据） | 架构 | 交付形态 | 验证状态 | 说明 |
| --- | --- | --- | --- | :---: | --- |
| **Windows** | **Windows 10（1607+） / Windows 11**（含 Server 2016+；Go 1.26 不支持 Win7/8/8.1） | `x86_64` (`amd64`) | `ZTEPlus-Tool-windows-amd64.exe` | ✅ 实机验证 | 单文件绿色版（约 8 MiB），内嵌 MIT Dropbear 2026.94，无需安装 Python/Node/管理员权限，优先以 Edge/Chrome `--app=` 独立窗口启动 |
| **macOS** | **macOS 12（Monterey）及以上**（含 macOS 13–15 / 26 / 27；Go 1.26 最低要求 macOS 12） | Apple Silicon (`arm64`) / Intel (`amd64`) | `ZTEPlus-Tool-darwin-{arm64,amd64}.zip` | ✅ 实机验证（`arm64`）<br />🧪 CI 构建（`amd64`） | 解压为 `ZTEPlus-Tool-macOS/` 文件夹（含 `启动 ZTEPlus 工具箱.command`、`使用说明.txt` 与内嵌 Dropbear 2026.94 的 `zteplus-tool`）；双击启动自动清理二进制隔离标记、关窗即停，避免未公证 `.app` 报“已损坏” |
| **Linux** | **Linux Kernel 3.2 及以上**（任意主流发行版，不依赖 glibc；不支持 WSL 1） | `x86_64` (`amd64`) / `ARM64` (`arm64`) | `ZTEPlus-Tool-linux-{amd64,arm64}` | 🧪 CI 构建 & 核心单测（Preview） | 完全静态二进制（`CGO_ENABLED=0`，内嵌 Dropbear 2026.94），桌面 GUI 可选 `xdg-open`/`zenity`，`--cli` 无头模式零图形依赖 |
| **Android** | **Android 8.0（API 26）及以上**（`targetSdk 35` / Android 15+） | `arm64-v8a`（64 位 ARM，不含 32 位 `armeabi-v7a`） | `ZTEPlus-Tool-android-arm64.apk` | 🧪 CI 构建 & 核心单测（Preview） | 侧载 APK（内嵌 Dropbear 2026.94），支持 Wi-Fi 进程绑定、前台保活、应用内冷备库与 SAF 文件选择/另存导出 |
| **iOS** | — | — | ❌ 不支持 | — | 面向局域网原厂 Telnet/SSH 引导与离线文件刷写，不做 iOS 构建或 App Store 适配 |
| **Python CLI（`tools/`）** | Windows 10+ / macOS 12+ / Linux + **Python 3.10+** | 跨架构 | 源码脚本（零 pip 依赖） | ✅ CI 单测 + 实机验证 | CI 在 **Python 3.12** 持续验证（277+ 项单测全绿），适合自动化脚本或高级排查 |

> 四端工具箱 `ZTEPlus-Tool` 的下载、独立使用场景、CLI 子命令（含 `zteplus-tool ctl` / `mcp` 及 6 个本地工具）与离线打包方式详见 [`companion/README.md`](../companion/README.md)。
