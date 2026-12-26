# ZTEPlus 架构原则与演进路线图

**ZTEPlus 是面向自有中兴零售路由器的零刷机本地管理与扩展平台。** 家庭用户在不替换原厂固件的前提下，完整保留原厂 Wi-Fi 驱动与 FFE/NPU 硬件加速，获得严格可逆的安装与恢复、全屋加密 DNS（DoT/DoH）与本地隐私/恶意/追踪域名过滤、设备管控、`.rpkg` 常驻插件生态与 AI MCP 运维能力。

> **当前版本与机型基线**：线上公开发行基线为 **`v2.3.5`**（主程序正式版，插件生态与 USB 外置存储标注 Beta），已完成 **12 款**中兴零售机型登记（其中 **11 款**完成全链路真机闭环验收）与 `ZTEPlus-Lite 0.2.1-beta` ARM64/ARMv5 双架构演进。

| 阅读目的 | 入口 |
| :--- | :--- |
| 确认机型支持级别与最低固件 | [兼容性矩阵](COMPATIBILITY.md) · [11 机型真机档案](devices/README.md) |
| 安装、卸载与紧急救援 | [安装与恢复指南](INSTALL-AND-RESTORE.md) · [ZTEPlus 工具箱](../companion/README.md) |
| 了解控制面与工具箱设计 | [总体架构设计](design/ARCHITECTURE-DESIGN.md) · [五端工具箱架构](design/COMPANION-ARCHITECTURE.md) |
| 查阅插件包格式、权限与救援 | [插件 Beta 操作手册](PLUGIN-BETA.md) · [RPKG v1/v1.1/v1.2](design/RPKG-V1.md) · [插件生态与长期兼容](design/PLUGIN-ECOSYSTEM.md) |
| 查阅历史版本变更与验收记录 | [发行说明（v2.0.0–v2.3.5）](versions/README.md) · [机主复验回执](design/DEVICE-VALIDATION.md) |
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

---

## 2. 近期目标（`v2.3.0`：新机型矩阵收官 & 基线打磨）

1. **完成本轮新购 4 台路由器的全链路真机闭环并发布 `v2.3.0`**：
   - **中兴星云 MAX（`ZXSLC SR1010`）**：✅ 已完成 5×2.5G 纯有线 + USB 3.0 + `/Plugin 40 MiB` 完整版三机联合验收（维护者全 7 阶段闭环 + 社区 PR #14 / #15、双 WAN 流量统计等成果合并）、脱敏档案与出厂固件本地留档；
   - **中兴巡天 AX3000 Pro+（`ZXSLC SR6110`）**：✅ 使用 `ZTEPlus-Lite 0.1.2-beta` 完成首次真机安装、冷启动与性能测试，并完成还原验收与固件本地留档。`0.2.0-beta` 提高了 ARM64 规则、缓存与内存上限，并新增原生 DoH、基于 `/proc` 的流量统计和单设备断网暂停功能；
   - **中兴巡天青春版 AX1500（`ZXSLC SR6001_T`）**：✅ 已完成 128M RAM / 4M `/Plugin` / `uid=500` 受限 Telnet 的 `tier1_config` 避坑、离线深度逆向归档与纯净还原闭环；
   - **中兴巡天 AX3000T（`ZXHN E2631_T`）**：✅ 已完成 128M RAM / 4M `/Plugin` / `mt7916` / `uid=0(root)` 免重启关 Telnet 的 `tier1_config` 避坑、离线深度逆向归档与纯净还原闭环；
   - 对齐 `docs/ROADMAP.md`、[`docs/COMPATIBILITY.md`](COMPATIBILITY.md)、四端 `ZTEPlus-Tool` 与官网支持矩阵，随 `v2.3.0` 正式发版同步推出更新后的多平台安装包。
2. **现有机型体验补强**：
   - 补齐带 USB 机型（如星云 MAX、问天 BE7200 系列）的 USB 外置存储长稳实机验证（多日挂载、热插拔与冷重启恢复）；
   - 持续观察 512M + 大闪存主路由（如星云 MAX）多插件并发场景，如有需要仅微调默认单插件/插件池配额上限，不改 4 档结构；
   - 持续吸收社区机主复验回执（含 BE7200 Max 卸载复验、紧凑档 `SR7011` 与 Lite `E2631` 插件单槽长稳补测）。

---

## 3. 中期目标（`v2.4.x`：小闪存与紧内存机型的“正道”扩展）

针对 `256 MiB` 内存 / `5 MiB` 可用闪存的无 USB 机型（如巡天 AX3000 Pro+ `ZXSLC SR6110`），在**绝不破坏零刷机红线与 `/status ≥ 2.50 MiB` 闪存底线**的前提下探索轻量化扩展：

1. **微型单槽插件生态（纯 C / musl 静态 / 极简脚本）**：
   - 绕开 Go 运行时动辄 `2–4 MB` 的体积瓶颈，探索 `20–200 KB` 级超轻量单槽实用插件，原生适配 Lite ARM64 单槽运行器（复用现行 `.rpkg` 清单与工具箱救援链路）。
2. **可选的局域网无盘内存加载（面向有 NAS / 旁路由用户）**：
   - 评估闪存仅保留极小引导配置、开机联网后从局域网可信源拉取校验通过的组件到 `tmpfs` 纯内存运行的无盘模式；
   - 全程零闪存写入，并严格受物理内存余量门禁保护，不强行塞入重型全家桶。

---

## 4. 远期高阶实验路线（`v2.5` / `v3.0`，当前仅立项规划、暂不开工）

> **阶段定位**：本节仅作立项论证与技术基线留档，**当前阶段不开工**，且始终独立于稳定主线，不改变零刷机产品定位。

**方向：基于原厂内核的纯内存可逆「外挂内核模块（`.ko`）」加速实验**（仅内存 `insmod` 加载，断电重启自动恢复原厂，绝不刷写内核分区）。

### 4.1 前期离线核查结论（已留档，未来直接沿用）

- 已归档全系机型均未强制拦截未签名内核模块：
  - **7 款主力机型**（巡天 BE5100、巡天 BE5100 Pro+、问天 BE6800 Pro+、问天 BE7200 Pro+、问天 BE7200 Max、星云 MAX、巡天 AX3000 Pro+）共用同一套 `5.4.196` 内核与完全一致的 `vermagic`（`5.4.196 SMP mod_unload aarch64`，未启用 `MODULE_SIG` 与 `MODVERSIONS`）；
  - 巡天 BE3600 Pro（`6.1.33`）亦未开启 `MODULE_SIG_FORCE`。
- 全系原厂内核均已裁剪 `CONFIG_SWAP`，因此**明确不规划 `zram` / swap 扩展**；同时**明确不规划利用 `.ko` 动态切分未分配 MTD 闪存**。

### 4.2 未来正式启动时的 4 步硬门槛

1. **离线逆向 ABI 结构体校准**：基于本地已归档的各机型原厂 `.ko`（`np.ko` / `xdpi.ko` / `switch.ko` 等），反汇编核对被中兴改写过的 `sk_buff`、`nf_conn`、`net_device` 精确字节偏移与大小，验证跨机型一致性后沉淀出 `5.4.196` 专属兼容头文件；
2. **先做防“重启死循环”熔断护栏**：加载 `.ko` 前先写入试跑标记，仅当连续稳定运行超过 `60` 秒后才落盘确认；若期间触发 Kernel Panic 或看门狗重启，下次开机自动禁止加载并告警，降低设备陷入重启死循环的风险；
3. **首批高性价比袖珍 `.ko` 验证（先在主力机巡天 BE5100 单机压测）**：优先目标为 **`wireguard.ko`**（内核态 WireGuard，约 `80–120 KB`）、**`xt_TPROXY.ko` + `xt_socket.ko`**（原生透明代理免 TUN 拷贝，约 `15–30 KB`）、**`ip_set` / `xt_set`** 与 **`tcp_bbr.ko`**（`< 10 KB`），验证稳定后再按偏移一致性逐步覆盖同内核 7 款机型；
4. **按需扩展 `6.1.33`**：视实际需求单独为巡天 BE3600 Pro 的 `6.1.33` 内核校准头文件；32 位老核 `4.1.25` 投入产出比低，不单独投入。

---

## 5. 当前控制面、工具箱与已发布里程碑

### 5.1 已发布版本演进（`v2.0.0` → `v2.3.5`）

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
| **`v2.3.5` AI 原厂网页接口、USB 迁移与代理更新** | 新增工具箱 iOS 未签名 IPA，修复首次固化 SSH 偶发超时（Issue #29）。新增 AI 原厂 `:80` 网页接口 MCP（独立 `0600` 凭据验证直管 NAT/防火墙/定时重启/Mesh 漫游/DMZ/按 MAC 限速/Samba）、USB 插件闪存↔U 盘双向迁移/去重与可选增量日志归档（PR #28）、联网设备页声明式 `web_ui.device_action` 插件入口（PR #26）、流量页双 WAN 分口展示（PR #24）、在线更新/市场/规则环境变量代理（#27）及 MCP 与面板一致性修复（PR #25） | ✅ 已发布 |

### 5.2 当前能力基线摘要

- **路由器控制面（`src/zteplus/` + `web/`）**：零第三方依赖单文件 Go 控制面 + 内嵌离线 Preact/Vite 控制台；`:1054` 全屋加密 DNS（DoT/DoH）与零指针紧凑内存 `dnsguard` 过滤（16 槽位 / 17 套预设 / `compact`–`ultra` 四档）；按设备限速/暂停、24h 流量与异常上传预警、防蹭网推送、HA 桥接、IPv6 动态放行墙、WOL、安全护盾与抓包 `netcap`；分档本机快照、便携备份（`ZTEP0`/`ZTEP1`）与 80 字节 `ZTEPSIG1` Ed25519 验签自升级（35s 只读试用 + 零拷贝 `.prev` 自动回退）。
- **五端独立工具箱（`companion/` + `tools/`）**：覆盖 Windows (`amd64`)、macOS (`arm64`/`amd64`)、Linux (`amd64`/`arm64`)、Android (`arm64` APK) 与 iOS 16+（未签名 IPA），内嵌 3 套 MIT Dropbear 2026.94（含静态 `musl libc` ARM64/ARMv5）；提供离线冷备库、同机身份校验、`standard`/`full` 两档零残留复原与主程序失联时的网络/插件独立救援；`tools/` 保留零 pip 依赖 Python 3.10+ 离线契约与只读巡检工具。
- **AI 运维与插件生态（`plugins/` + `skills/`）**：原生 `/api/v1/mcp` 提供 32 个路由器工具（18 标准只读 + 6 标准写 + 6 默认锁定的原厂底层调优 + 2 验证原厂密码解锁的原厂网页接口工具）与 `zteplus-tool ctl` / `mcp`；完整版支持 RPKG v1.2 多插件、原生 DNS/`REDIRECT` 钩子与社区市场按架构/空间自动分发，Lite 保留单槽运行与独立救援。

---

## 6. 发布门禁与验收标准

每次正式版本（含 `v2.3.0` 及后续版本）放行均须满足以下离线与真机门禁（早期 `v2.0.0` 逐项验证归档见 [`versions/v2.0.0-validation.md`](versions/v2.0.0-validation.md)）：

- **全量离线 CI 零告警**：`src/zteplus`、`companion` 均须 `gofmt` 零差异、`go vet` 与 `go test -race` 全绿；`web/` 满足零外链且总 gzip `≤ 250 KiB`、单 JS `≤ 100 KiB`；`tools/`（含 `REQUIRE_RPKG_INTEROP=1` 与 12 机型公开契约校验）与 `site/` 全站链接/锚点校验全绿。
- **体积、闪存与可逆性守卫**：`src/zteplus/go.mod` 零第三方依赖；Lite ARMv5 严守零 VFP/NEON 与签名后 `≤ 1,730,150 B` 压缩上限；完整版 `/Plugin` 与 Lite `/status` 安装及原地升级后严格保持 `≥ 2.50 MiB` 余量；恢复路径零残留且不破坏原厂固件、Wi-Fi 与 FFE。
- **构建、签名与隐私合规**：先经 [release-dry-run.yml](../.github/workflows/release-dry-run.yml) 预演再打正式 `v*` tag；逐项核对 `manifest.json`、Ed25519 签名、`SHA256SUMS.txt`、[`SOURCE-OFFER.md`](../SOURCE-OFFER.md) 与 [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)；严禁任何真实 `config.bin`、原始 XML、MAC/SN、密码或本地归档入库。
- **证据分层披露**：严格区分离线回归通过、历史真机记录与本版实机验收，未覆盖的机型或长稳场景（如 USB 长稳、Lite 单槽带载、Android 多机型后台保活）继续如实标明 Beta 或待社区补验。
