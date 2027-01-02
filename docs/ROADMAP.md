# ZTEPlus 架构原则与演进路线图

**ZTEPlus 是面向自有中兴零售路由器的零刷机本地管理与扩展平台。** 家庭用户在不替换原厂固件的前提下，完整保留原厂 Wi-Fi 驱动与 FFE/NPU 硬件加速，获得严格可逆的安装与恢复、全屋加密 DNS（DoT/DoH）与本地隐私/恶意/追踪域名过滤、设备管控、`.rpkg` 常驻插件生态与 AI MCP 运维能力。

> **当前版本与机型基线**：最新公开发行版本见 [`docs/versions/README.md`](versions/README.md)（主程序正式版，插件生态与 USB 外置存储标注 Beta），最新已登记机型与真机闭环状态统一以 [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) 与 [`docs/devices/README.md`](devices/README.md) 为准。

| 阅读目的 | 入口 |
| :--- | :--- |
| 确认机型支持级别与最低固件 | [兼容性矩阵](COMPATIBILITY.md) · [真机硬件档案](devices/README.md) |
| 安装、卸载与紧急救援 | [安装与恢复指南](INSTALL-AND-RESTORE.md) · [ZTEPlus 工具箱](../companion/README.md) |
| 了解控制面与工具箱设计 | [总体架构设计](design/ARCHITECTURE-DESIGN.md) · [五端工具箱架构](design/COMPANION-ARCHITECTURE.md) |
| 查阅插件包格式、权限与救援 | [插件 Beta 操作手册](PLUGIN-BETA.md) · [RPKG v1/v1.1/v1.2](design/RPKG-V1.md) · [插件生态与长期兼容](design/PLUGIN-ECOSYSTEM.md) |
| 查阅历史版本变更与验收记录 | [版本发行说明](versions/README.md) · [机主复验回执](design/DEVICE-VALIDATION.md) |
| 本机诊断、自动化与 AI 运维 | [健康中心与自动化](AUTOMATION.md) · [面板、事件时间线与 MCP](design/CONSOLE-AND-TIMELINE.md) |

---

## 1. 长期架构硬约束（不动摇）

以下两条作为 ZTEPlus 长期迭代的架构总纲，后续任何功能或机型适配均不得突破：

1. **守住「零刷机、保原厂硬件加速、严格可逆」护城河**：
   - 绝不替换原厂内核、不做 OpenWrt 移植、不修改 U-Boot 或 MTD 分区表、不强挖未分配闪存（规避 NAND 坏块表 BBT 变砖风险及原厂 OTA 覆盖风险）。
   - 不删占原厂自带插件分区（如原厂有棒棒 / 网易 UU / 测速等专用分区），严格遵守闪存安全余量底线（`/Plugin` 与 Lite `/status` 均须保持 **`≥ 2.50 MiB`** 可用空间）。
   - 路由器端 `src/zteplus/go.mod` 维持纯 Go 标准库零第三方依赖；Web 控制台零外链且总 gzip `≤ 250 KiB`、单 JS `≤ 100 KiB`；公开版本纯净合规，不预置第三方转发核心。
2. **维持“三轴正交”机型适配模型，不再细分运行时档位**：
   - **支持级别轴**：完整版（`full`）/ 轻量版（`lite_beta`）/ 仅工具箱冷备与还原（`tier1_config`）；
   - **内存档位轴**：保持现有 4 档（`compact 256M` / `standard 512M` / `pro 1G` / `ultra 2G+`）不变，**不再拆出 `standard_plus` 等细碎档位**；
   - **能力特征轴**：大闪存、纯有线（`VirtualCard=1`）、2.5G/10G、USB 外置存储、ARMv8 硬件 AES-CE 加速、不同自启方式（`plugininfo` / `qduu` / `owdpts` / `none`）等差异全部通过实时探测值与正交能力标签表达，防止组合爆炸。
3. **控制宿主机历史脚本自愈边界，并在 `v3.0` 统一退役历史遗留**（无遥测前提下的防膨胀纪律）：
   - **准入门槛**：仅针对在线 OTA 无法直接替换的宿主机外部启动脚本（`/Plugin/ssh32/start.sh`、`/Plugin/apps/{zteplus,ssh32}/start.sh`、`/Plugin/apps/zteplus/init.sh`）且会造成开机断网/红灯、原厂 `/dev` 节点缺失或核心功能不可用的历史缺陷，才允许加入 `src/zteplus/internal/platform/devheal.go`；所有自愈必须幂等、未命中时零闪存写入并严守 `/Plugin ≥ 2.50 MiB` 底线。
   - **`v3.0` 历史脚本自愈清账**：当前 `v2.x` 周期保留 4 项历史脚本自愈（`PatchLegacySSHDevtmpfsScript`、`PatchLegacyPluginStartWrapper`、`PatchLegacySSHStartWrapper`、`PatchLegacyInitTmpfsScript`）；待未来发布 `v3.0` 大版本时，在升级说明中声明「需先经 `v2.4.5+` 过渡升级」，随后一次性移除上述 4 项 `v2.x` 历史脚本补丁（仅保留运行时 `/dev` 节点兜底检查）。
   - **`v3.0` 历史协议与 `v1.x` 内部遗留清账（带一次性无感迁移）**：
     - **集中移除**：`ModeHybrid` / `ModeTunOnly` / `ModeExplicit` 与 `dataplane` 对应死路径（`RoutePort`、`FakeIPCIDR`、`ReservationInUse`、`CaptureActive`、`DNSFakePort :1053`）、`RoleSmart` / `RoleGlobal` / `uu_coexist`、恒为 `false` 的 `smart_running` / `dns_smart` 字段及 `devmock` 旧版模拟数据；
     - **无感迁移守卫**：读取旧 `config.json` 或恢复旧 `.zteplus` 备份时做一次性折算（`smart`/`global` → `adblock_only`，`uu_coexist=true` → `direct_clean`），确保老用户升级与还原零断网；
     - **明确保留的现役护栏**：`UUDPorts`（插件 UDP 转发避让网易 UU）、暂停设备上网顺带封锁 `7890`/`7892`（防止借第三方代理插件绕过暂停）与广告订阅拉取对 `198.18.0.0/15` Fake-IP 的降权保护均在现役生效，继续保留。

---

## 2. 近期已完成与持续打磨（`v2.4.x` 基线）

1. **已完成 `v2.3.x`–`v2.4.8` 机型矩阵与体验升级**：
   - 已登记 **15 款**中兴原厂路由器（其中 **13 款**完成全链路实机验收，涵盖完整版、`ZTEPlus-Lite (Beta)` 与基础工具箱机型，详见 [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) 与 [`docs/devices/README.md`](devices/README.md)）；
   - 已落地全栈体积瘦身、`ztheme v1` 前端外观解耦底座、移动端外置备份同步、插件市场内嵌下架过滤清单与多源容灾。
2. **现有机型与小闪存体验补强（`v2.4.x` 持续收口）**：
   - 补齐带 USB 机型（如星云 MAX、问天 BE7200 系列）的 USB 外置存储长稳实机验证（多日挂载、热插拔与冷重启恢复）；
   - 持续吸收社区机主复验回执（含 BE7200 Max 彻底还原与复装复验、晴天墙面路由 AX3000 闭环复验、紧凑档 `SR7011` 与 Lite 插件单槽长稳补测）；
   - 面向 `256 MiB` 内存 / `5 MiB` 可用闪存的无 USB 机型（如 `SR6110`），继续探索 `20–200 KB` 级纯 C/musl 微型单槽插件与可选局域网无盘内存加载；
   - 同步推进基于 `ztheme v1` 底座的多套前端视觉主题打磨及社区协作的多语言文档本地化。

---

## 3. 下一阶段主线（`v2.5`：原厂零刷机纯内存 `.ko` 外挂加速实验）

> **阶段定位**：面向坚守原厂固件与满血 Wi-Fi/FFE 加速的存量中兴机型，探索**纯内存可逆「外挂内核模块（`.ko`）」加速实验**（仅内存 `insmod` 加载，断电重启自动恢复原厂，绝不刷写内核分区、不耦合进 `zteplus` 主程序）。

### 3.1 首期范围与候选方向（小步验证、先稳后全）

- **首期聚焦平台**：优先面向占比最高的同核主力家族 **`ZX279133 + Linux 5.4.196 aarch64`**（BE5100 / BE5100 Pro+ / BE6800 Pro+ / BE7200 Pro+ / BE7200 Max / 星云 MAX 等）；`6.1.33` 视实测需求后续评估，`4.1.25` 投入产出比低不单独投入。
- **首期优先评估模块**（按 ABI 风险从低到高、逐项单机验收）：
  - **网络拥塞与匹配加速**：`tcp_bbr.ko`（低侵入拥塞控制）、`ip_set.ko` / `xt_set.ko`（海量规则毫秒级集合匹配），并进一步评估内核态 **`wireguard.ko`**；
  - **USB 外设与存储驱动**（面向带 USB 机型）：`exfat.ko` 文件系统驱动、常见 USB 网卡 / 手机 USB 共享网络驱动（如 `cdc_ether` / `rndis_host` / `r8152` 等）。
- **明确排除的高风险/不可行方向**：
  - 全系原厂内核均未开启 `CONFIG_SWAP`，**明确不规划 `zram` / swap 扩展**；
  - **绝不规划**利用 `.ko` 改写 MTD 分区、修改原厂内核分区或侵入原厂 Wi-Fi/FFE 闭源驱动内部结构。

### 3.2 四道上线硬门槛

1. **内核 ABI 严格匹配与指纹核验**：模块包按 `(arch, uname -r, vermagic_hash)` 精确索引；加载前强制核验内核版本、原厂现存 `.ko` 的 `vermagic` 指纹与 `/proc/kallsyms` 关键符号，**任一项不匹配即自动拒载并回退至用户态实现**；
2. **60 秒试跑防“重启死循环”熔断护栏**：`insmod` 前先落盘试跑标记，仅当连续稳定运行满 `60` 秒且心跳正常后才确认放行；若期间触发异常重启，下次开机检测到残留标记即自动跳过全部 `.ko` 加载并标红告警，杜绝变砖或无限重启；
3. **独立实验插件解耦与单机压测**：以独立可选 `.rpkg` 实验插件形式交付，优先在主力机（BE5100 / 星云 MAX）完成长稳、吞吐与温升压测，确认零副作用后再逐步开放其他同核机型；
4. **纯净合规边界**：仅构建和分发开源内核模块源码产物，绝不修改或再分发任何厂商原厂固件与闭源驱动。

---

## 4. 进阶跨生态路线（`v2.6`：ZWRT / OpenWrt 适配与工具箱社区适配包）

> **阶段定位**：**分层互补、不重复造“官改内核”**。ZTEPlus 继续守住原厂零刷机基本盘，同时将现代控制台、`.rpkg` 插件生态与 AI MCP 运维层延伸至开源固件生态（**ZWRT**、**OpenWrt / ImmortalWrt** 及通用 Linux 路由），并把工具箱的机型适配能力解耦开放给社区，实现「表层一键应用、深层开放底座」。

### 4.1 核心方向

1. **ZWRT / OpenWrt 控制面原生适配（零刷机风险跨品牌破圈）**：
   - 完善 [`src/zteplus/internal/platform/`](../src/zteplus/internal/platform/platform.go) 既有的通用适配器（`PriorityGeneric` / OpenWrt 适配层），原生兼容 `nftables`（`fw4`）与 `iptables`、标准 SSH 接入与 `uci` 系统状态采集；
   - 让已运行 **ZWRT**（如星云 MAX `SR1010` / 问天 BE7200 Max `SR7420` 等基于开源内核与 NPU 微码的进阶设备）以及其他品牌 OpenWrt / 通用 Linux 路由器的用户，均可一键部署 ZTEPlus 现代面板、插件市场与 AI MCP 运维能力。
2. **工具箱外置适配包与去中心化社区适配市场**：
   - 将 `ZTEPlus-Tool` 拆分为**精简稳定的核心引擎**（HTTP / SSH / Telnet / 容器编解码 / 冷备保险箱 / 空间门禁 / 验签与黑名单过滤）+ **外置适配包（Adapter Pack）**；
   - 常规机型（含中兴新机型与标准 OpenWrt/Linux 通用接入）采用**纯声明式配置描述**；异构机型如需脚本逻辑，仅允许在**工具箱内置受限沙箱**内运行，严格限制仅可调用当前目标路由器 IP 的通信原语，**禁止访问用户本机文件系统、本地私钥或任意外网**；
   - 采用与插件市场一致的去中心化 GitHub Topic 发现模式 + 官方精选内置基线 + 轻量内嵌下架过滤清单，并向社区开发者与 AI 助手提供本地调试/打包模式。
3. **双槽安全前置与进阶折叠入口（严守边界）**：
   - 针对具备官方 A/B 双槽且社区开源固件已验证的进阶机型，社区适配包可在深层折叠的「开发者 / 进阶工具」入口中提供只读整槽冷备、本机参数校验、双槽状态核查与回切辅助；
   - 工具箱主界面保持纯净零刷机体验，**绝不内置或分发任何厂商原厂固件、引导程序（U-Boot）或闭源二进制**，所有高风险进阶操作均须强制先冷备并明示第三方社区来源与风险自负。

---

## 5. 当前控制面、工具箱与已发布里程碑

### 5.1 已发布版本演进（`v2.0.0` → `v2.4.9`）

| 里程碑 | 核心交付 | 状态 |
| :--- | :--- | :---: |
| **基础离线工具链与三层多机型架构** | Type-4 配置容器往返编解码（含满块补零修复）、`DeviceProfile` + `hwprofile` 四档内存分级、`internal/wifi`（MTK `iw` / QCA `wlanconfig`+`apstats`）与 `internal/stocktune`（TR-181 `NatPtMapping` / `FWPM`） | ✅ 已完成 |
| **`v2.0.0`–`v2.0.5` 公开发行基线** | 零刷机控制面正式版、全屋加密 DNS（DoT/DoH）与 `dnsguard` 过滤、30 工具三级 AI MCP 与双端回滚、四端 `ZTEPlus-Tool`、RPKG v1 多插件热加载与 Lite 单槽、7 大市场分类、`dl.zteplus.org` 加速与插件通知桥 | ✅ 已发布 |
| **`v2.1.0` 运行时与生态扩展** | RPKG v1.1（`runtime` 共享运行时、`requires_pkg` 软复用、`xz_runtime`、0 常驻定时 `task`、`reload`/`healthcheck`/`host_api` 能力桥）、`zteplus-box` / `zteplus-compact`、USB 外置存储（Beta）、`internal/platform` 跨品牌适配接口、无密钥 `.zteplus` 备份配方与 `rpkg init`/`dev` | ✅ 已发布 |
| **`v2.2.0` 远程访问与组件联动** | 侧栏「远程访问」一级分类、网络/过滤/流量页插件快捷卡片、官方公共组件一键联动安装与原位空间清理、RPKG v1.2 `plugins:read`、`ssh-tunnel v1.1.0` 与 `ZTEPlus-Lite 0.1.1-beta` | ✅ 已发布 |
| **`v2.3.0` 新机型收官与全栈打磨** | 11 款机型矩阵（新增星云 MAX、AX3000 Pro+、AX3000T、AX1500）、`ZTEPlus-Lite 0.2.0-beta`（ARM64/ARMv5、DoH、`/proc` 遥测、`ZTEPLUS_PAUSED`）、双 WAN 流量统计、USB 配置同步、256M 低内存过滤与全栈审核收口 | ✅ 已发布 |
| **`v2.3.1` 面板交互与插件细节修复** | 在线升级解压峰值预检与醒目报错、远程访问/插件界面加载过渡与静态资源私密缓存、侧边栏零闪烁、插件自动注入宿主 `SSL_CERT_FILE` 根证书与官方插件专属加速 | ✅ 已发布 |
| **`v2.3.2` EasyMesh、双 WAN DNS 与兼容修复** | EasyMesh 子路由状态展示（PR #20）、双 WAN 分出口 DNS 解析与缓存隔离（PR #21）、进入系统页自动检查更新、升级时按空闲内存临时放宽 tmpfs 上限、兼容旁路由 Fake-IP（#19）与工具箱自动升级旧版 SSH 脚本 | ✅ 已发布 |
| **`v2.3.3` AX5400 Pro+ 适配、规则多线回退与设备图标** | 新增 AX5400 Pro+（`ZXSLC SR6211`）Lite ARM64 适配（PR #22）与 `br0` 晚就绪延迟监听、内置过滤规则官方多线自动回退与 IPv4 优先拨号、设备手动选择图标与向下兼容、`ZTEPlus-Lite 0.2.1-beta` 中文下载排障提示 | ✅ 已发布 |
| **`v2.3.5` AI 原厂网页接口、iOS IPA 与 USB 迁移** | 新增工具箱 iOS 未签名 IPA，修复首次固化 SSH 偶发超时（Issue #29）。新增 AI 原厂 `:80` 网页接口 MCP（独立 `0600` 凭据验证直管 NAT/防火墙/定时重启/Mesh 漫游/DMZ/按 MAC 限速/Samba）、USB 插件闪存↔U 盘双向迁移/去重与可选增量日志归档（PR #28）、联网设备页声明式 `web_ui.device_action` 插件入口（PR #26）、流量页双 WAN 分口展示（PR #24）、在线更新/市场/规则环境变量代理（#27）及 MCP 与面板一致性修复（PR #25） | ✅ 已发布 |
| **`v2.3.6` 设备链路拓扑、市场加速查更新与开放底座** | 新增联网设备页有线口号/Wi-Fi 频段/Mesh 所属节点与链路详情（PR #40）、已安装插件手动检查更新与升级角标（Issue #39）、插件市场官方加速源与自动回退、第 9 款官方插件「组播转单播」及双开放社区底座（`zteplus-box v2.5.0` / `zteplus-runtime`）、工具箱局域网 HTTP 高速拉取 Dropbear、SR7420 交换芯片端口计数（PR #41）、AX3000 轻量版开 SSH 修复（PR #38）、桥接上行开机巡检优化（PR #35）、Mesh 子路由在线探活（PR #42）及防火墙数据面与更新竞态加固 | ✅ 已发布 |
| **`v2.3.7` SSH 自动重绑、DNS 恢复与排障升级** | 修复原厂 DNS 断网恢复后长期误报超时及兜底预算不足（PR #49 @conversun）、AP/桥接模式开机切换局域网 IP 后 SSH 绑死旧地址断连（#34）、conntrack 去重与非 WAN/本机 DNS 过滤修复连接数与估算速率失真（#46）、ZTEPlus-Lite DoH 256M 长稳加固与重装指引（#47）、工具箱 `401` 中文指引/截图指纹/现场脱敏复制及 `:9099` 面板错误码与文字诊断摘要 | ✅ 已发布 |
| **`v2.3.8` 设备流量账本、原厂备注同步与多源容灾** | 新增原厂设备备注一键同步/回写与 30 天分 MAC 流量账本/导出、GitLab 与 CNB 官方多源自动同步及全端无感容灾、星云 MAX PoE 识别与 BE7200 Max 3B6 适配（PR #50 @WSJAAS）、`ZTEPlus-Lite 0.2.2-beta` 时区与拦截记录渲染修复、Lite 面板清理死锁与 Telnet 缓冲修复（#47）、SSH 多 IP 绑定与 `/proc/net/tcp` 诊断兜底（#36）及高信噪比脱敏诊断升级 | ✅ 已发布 |
| **`v2.3.9` 纯内存遥测、只读 MCP 体检与工具箱发现** | 新增纯内存分档遥测环与异常快照、33 工具只读 MCP 扩展（`router_digest` 一键体检、Conntrack/内核/启动日志/进程/路由深度只读、DNS 聚合与隐私分层）、工具箱默认网关探测/局域网扫描/AP 接错口提示与跨主机密码隔离、NAS 局域网互传防 PCDN 误报、SR7410 硬件计数/多 IPv6/冷启动时钟护栏及 RPKG 只读 `traffic/dns/system:read` 与按需 `$RPKG_USB_DATA_DIR` | ✅ 已发布 |
| **`v2.4.0` 全栈体积内存瘦身、密码体系防混淆与社区修复** | Full/Lite/Web 全栈瘦身（切回系统字体、`Full .xz` 减 260 KiB、`ZTEPlus-Lite 0.2.3-beta` ARMv5 `.xz` 净减 50.5 KiB 覆盖双坏块 `/status`、启动堆 `-1.33 MiB` 与 conntrack 分配 `-99.66%`）、PR #58 修复 BE6800 Pro+ 4B8 同源底包冷备冲突（#52）、PR #57 多端密码边界防混淆引导/`stock-web` 仅保存模式/一次性 Telnet 密码条与 Lite 双框确认、PR #56 DoH 失效重连与告警、PR #55 本地时区跨天、PR #54 历史窗口加权均速与累计、PR #53 网页 OTA 版本同步及在线设备策略同步修复 | ✅ 已发布 |
| **`v2.4.1`–`v2.4.7` 定时自升级、全机型硬件测速与稳定性收口** | 定时自动升级与更新三档整合、DNS 拦截排行、按设备外网拆分与手动清空累计流量（#89）、开机解除原厂阻塞与 APP 重启不拨号修复（#71）、USB 插件执行缓存自动回收、IPv6 放行 30s 自愈、全机型交换芯片直读硬件计数与高负载 2:1 拍频锯齿修复、网速单位切换（Mbps / MB/s / 自动）、BE7200 Max 3B6 卸载复验与换口跟随（#66 / #68）、晴天墙面路由 AX3000（`SR6105`）初步适配、`ZTEPlus-Lite 0.2.5-beta` 冷启动自动拉取广告订阅及全控制台 UI 巡检 | ✅ 已发布 |
| **`v2.4.8` 新机型扩充、外观解耦底座与移动端外置备份** | 新增晴天 BE5100 Pro+（`SR7115`）完整版与巡天 AX3000（`E2633`）Lite Beta 全链路实机验证；新增纯前端外观自定义与浏览器本地壁纸（`ztheme v1` 底座）、系统页「精简视图」开关（#96）、内置插件市场下架过滤清单；Android / iOS 工具箱新增单私钥导出与外置备份目录绑定自动同步；修复 AP/桥接关本地 DNS 体检误报（#95）与 DNS 日志悬停跳动（#98） | ✅ 已发布 |
| **`v2.4.9` 深色模式切回、Lite 一键清空订阅与旧版 ThinkLua 识别修复** | 修复面板与官网 `/demo/` 切换深色模式后切不回浅色及 `startViewTransition` 异常卡死；`ZTEPlus-Lite 0.2.6-beta` 新增一键「清空订阅」按钮（#82）；修复工具箱旧版 ThinkLua 探针与登录分支误判（#102）；合并英文 README 补全（PR #103）并新增文档一致性 CI 门禁 | ✅ 已发布 |

### 5.2 当前能力基线摘要

- **路由器控制面（`src/zteplus/` + `web/`）**：零第三方依赖单文件 Go 控制面 + 内嵌离线 Preact/Vite 控制台；`:1054` 全屋加密 DNS（DoT/DoH）与零指针紧凑内存 `dnsguard` 过滤（16 槽位 / 17 套预设 / `compact`–`ultra` 四档）；按设备限速/暂停、24h 流量与异常上传预警、防蹭网推送、HA 桥接、IPv6 动态放行墙、WOL、安全护盾与抓包 `netcap`；分档本机快照、便携备份（`ZTEP0`/`ZTEP1`）与 80 字节 `ZTEPSIG1` Ed25519 验签自升级（35s 只读试用 + 零拷贝 `.prev` 自动回退）。
- **五端独立工具箱（`companion/` + `tools/`）**：覆盖 Windows (`amd64`)、macOS (`arm64`/`amd64`)、Linux (`amd64`/`arm64`)、Android (`arm64` APK) 与 iOS 16+（未签名 IPA），内嵌 3 套 MIT Dropbear 2026.94（含静态 `musl libc` ARM64/ARMv5）；提供离线冷备库、同机身份校验、`standard`/`full` 两档零残留复原与主程序失联时的网络/插件独立救援；`tools/` 保留零 pip 依赖 Python 3.10+ 离线契约与只读巡检工具。
- **AI 运维与插件生态（`plugins/` + `skills/`）**：原生 `/api/v1/mcp` 提供 33 个路由器工具（19 标准只读［含 `router_digest` 一键体检］ + 6 标准写 + 6 默认锁定的原厂底层调优 + 2 验证原厂密码解锁的原厂网页接口工具）与 `zteplus-tool ctl` / `mcp`；完整版支持 RPKG v1.2 多插件、9 款 MIT 官方插件、官方统一公共底座（`zteplus-box v2.6.0+`，内置 Lua 5.1 安全沙箱、Go 层安全反代/WebSocket/SSE、流式传输与 7 项微工具）、只读 `host_api` 权限域、原生 DNS/`REDIRECT` 钩子与社区市场按架构/空间自动分发，Lite 保留单槽运行与独立救援。

---

## 6. 发布门禁与验收标准

每次正式版本（含 `v2.3.0` 及后续版本）放行均须满足以下离线与真机门禁（早期 `v2.0.0` 逐项验证归档见 [`versions/v2.0.0-validation.md`](versions/v2.0.0-validation.md)）：

- **全量离线 CI 零告警**：`src/zteplus`、`companion` 均须 `gofmt` 零差异、`go vet` 与 `go test -race` 全绿；`web/` 满足零外链且总 gzip `≤ 250 KiB`、单 JS `≤ 100 KiB`；`tools/`（含 `REQUIRE_RPKG_INTEROP=1` 与全量已登记机型公开契约校验）与 `site/` 全站链接/锚点校验全绿。
- **体积、闪存与可逆性守卫**：`src/zteplus/go.mod` 零第三方依赖；Lite ARMv5 严守零 VFP/NEON 与签名后 `≤ 1,730,150 B` 压缩上限；完整版 `/Plugin` 与 Lite `/status` 安装及原地升级后严格保持 `≥ 2.50 MiB` 余量；恢复路径零残留且不破坏原厂固件、Wi-Fi 与 FFE。
- **构建、签名与隐私合规**：先经 [release-dry-run.yml](../.github/workflows/release-dry-run.yml) 预演再打正式 `v*` tag；逐项核对 `manifest.json`、Ed25519 签名、`SHA256SUMS.txt`、[`SOURCE-OFFER.md`](../SOURCE-OFFER.md) 与 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)；严禁任何真实 `config.bin`、原始 XML、MAC/SN、密码或本地归档入库。
- **证据分层披露**：严格区分离线回归通过、历史真机记录与本版实机验收，未覆盖的机型或长稳场景（如 USB 长稳、Lite 单槽带载、Android 多机型后台保活）继续如实标明 Beta 或待社区补验。
