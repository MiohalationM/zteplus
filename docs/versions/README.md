# ZTEPlus 发行说明（`docs/versions/`）

本目录记录 **ZTEPlus** 与独立四端工具箱 **`ZTEPlus-Tool`** 的公开发行说明。发布包、`manifest.json`（Ed25519 验签）与 `SHA256SUMS.txt` 请前往 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases)，后续规划见 [`docs/ROADMAP.md`](../ROADMAP.md)。

| 版本 | 类型 | 核心基线 | 状态 |
| :--- | :--- | :--- | :--- |
| **`v2.3.0`** | 新机型矩阵、Lite 0.2.0 与稳定性大更新 | 新增星云 MAX 完整版、巡天 AX3000 Pro+ 轻量版 ARM64、巡天 AX3000T / AX1500 工具箱适配（共 11 款机型）、双 WAN 实时流量统计、USB 配置同步备份、256M 紧凑档低内存过滤与 AdGuard 镜像加速及全栈审核修复 | [已发布](v2.3.0.md) |
| **`v2.2.0`** | 远程访问、公共组件联动与稳定性更新 | 侧栏「远程访问」一级分类、网络/过滤/流量页插件快捷卡片、官方公共组件一键联动安装与原位空间清理、RPKG v1.2 `plugins:read` 与 `ssh-tunnel v1.1.0` 三步向导/泛域名入口、BE5100 红灯与冷启动收敛修复、`ZTEPlus-Lite 0.1.1-beta` | [已发布](v2.2.0.md) |
| **`v2.1.0`** | 插件运行时与生态大更新 | RPKG v1.1 共享运行时（`zteplus-box` / `-shared.rpkg` 薄壳）、USB 外置存储（Beta）、备份插件配方、社区插件镜像加速、BE3600 Pro 原厂 UU 共存、多品牌适配接口与 `rpkg init`/`dev` | [已发布](v2.1.0.md) |
| **`v2.0.5`** | 插件市场 v2 与弱网体验更新 | 7 大永久分类与官方/社区筛选、近期热度等 4 种零遥测排序、空闲停滞检测与自动断点续传、一键安全取消下载、直贴 GitHub 仓库链接与 USB 存储微标预留 | [已发布](v2.0.5.md) |
| **`v2.0.4`** | 坏块门禁、加速源与插件体验更新 | 修复 `mtd0` 整盘坏块重复统计与出厂坏块误拦（容差 `≤20` 告警放行）、接入 `dl.zteplus.org` 为工具箱与路由 OTA 首选加速源、修复市场下载断流误报并补齐下载/上传实时进度条、官方插件扩至 7 款 | [已发布](v2.0.4.md) |
| **`v2.0.3`** | 排障与内存维护更新 | 升级四端工具箱脱敏排障报告（保留失败步骤轨迹、结构化错误码与环境标记，零隐私泄漏）、OTA 升级前自动回收已停插件 `tmpfs` 缓存、同步社区插件上架 Skill 与多机/EasyMesh 指南 | [已发布](v2.0.3.md) |
| **`v2.0.2`** | 插件通知桥更新 | 打通插件 → 宿主通知中心回环桥（`RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN`），插件直接复用面板配置的 Bark / Telegram / PushPlus / Server酱 / Webhook 渠道，官网接入 `dl.zteplus.org` 下载分流 | [已发布](v2.0.2.md) |
| **`v2.0.1`** | 维护与适配更新 | 新增问天 BE7200 Max（`SR7420`）适配与 Windows 往返校验修复、宿主-插件无环路 `RPKG_UPSTREAM_DNS` 与 `network.redirect_cidrs` 硬件直通、实机内存与安全护盾状态修复 | [已发布](v2.0.1.md) |
| **`v2.0.0`** | 正式版，插件功能同发标注 Beta | 零刷机控制面、全屋加密 DNS（DoT/DoH）与本地通用域名过滤、设备管控、家庭实用工具、全链路 AI（MCP）与原厂调优、独立全平台 `ZTEPlus-Tool` 与 RPKG v1 热加载插件平台 | [已发布](v2.0.0.md) |

插件 Beta 采用 [RPKG v1 / v1.1 / v1.2](../design/RPKG-V1.md)。完整版支持多插件，Lite 支持单槽。官方 8 款独立插件与官方公共组件均托管于各自开源仓库（MIT 协议）并接入社区插件市场，主程序升级不会自动安装或授权任何插件。参见[安装与救援手册](../PLUGIN-BETA.md)、[当前基线与里程碑](../ROADMAP.md#5-当前控制面工具箱与已发布里程碑)及[机主复验方案](../design/DEVICE-VALIDATION.md)。

本版[发布前验证记录](v2.0.0-validation.md)逐项列出已覆盖的宿主、版本兼容、权限和页面故障，以及尚待实机核验的部分。

> **合规与可复现构建**：每个版本的源码坐标、上游锁定提交与可复现构建命令均同步记录在 [`SOURCE-OFFER.md`](../../SOURCE-OFFER.md) 与 [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md)。历史归档说明仅保留已脱敏且符合当前纯净发行定位的记录。
