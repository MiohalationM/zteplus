# ZTEPlus 总体架构设计

> **文档状态**：面向 **`v2.4.x` 公开发版基线**（涵盖三层多机型架构［全部已登记机型详见 [`docs/COMPATIBILITY.md`](../COMPATIBILITY.md)］、33 个路由器内置 MCP 工具、工具箱人工救援与 `hwprofile` / `stocktune` / `platform`，开源 GPL-3.0）。
>
> **核心架构原则**：
> 1. **开源零依赖与纯净边界**：项目整体以 **GPL-3.0** 开源发布，路由器控制面与 `ZTEPlus-Lite` 均严格零第三方 Go 依赖，仅面向用户合法拥有的自有零售中兴路由器（局域网本机管理员密码操作）；不分发原厂固件镜像、闭源二进制或任何第三方转发核心，不挂返利链接。
> 2. **三层支持分级与多机型统一架构**：面向 ARM64 `/Plugin` 系机型提供完整 Tier 2 套件（`full`，涵盖 512M/1G/2G+ 标准/高配及 256M `compact` 紧凑档）；面向无 `/Plugin`（或 256M 轻量分区）机型提供隔离驻留 `/status/zteplus-lite`（E2633 为 `/tmpapp/permanent/zteplus-lite`）的 **`ZTEPlus-Lite (Beta)`**（`lite_beta`，同时支持 32 位 ARMv5 软浮点机型 `E2631`/`E2633`/`SR6105` 与 64 位 ARM64 机型 `SR6110`/`SR6211`）；128M RAM 或无自启守护机型开放 `tier1_config`（冷备 / Telnet / 还原，如 `SR6001_T`/`E2631_T`）。最新已登记机型与实机验收状态统一见 [`docs/COMPATIBILITY.md`](../COMPATIBILITY.md) 与 [`docs/devices/README.md`](../devices/README.md)。
> 3. **全屋加密 DNS（DoT/DoH）与通用隐私域名过滤**：控制面内建 `dnsguard` 零指针压缩引擎（`compact` 250k / `standard` 800k / `pro` 1.5M / `ultra` 2M）、多组公共加密 DNS 上游测速优选与内网 Hosts，保留原厂 `ip_forward=0` 与 FFE/NPU 硬件直连，并挂载 IPv6 DNS 防逃逸护栏（`ZTEPLUS_DNS6_GUARD`）。
> 4. **全屋管控、实用工具与 AI MCP**：内建按设备策略、实时流量与异常上传预警、防蹭网推送、Home Assistant 桥接、原厂 UU/玩辰共存、SideStore `10.7.0.1` 局域网反射器、`stocktune` Level-3 凭证与两阶段自动回滚底层调优、以及原生 **33 工具** Streamable HTTP MCP 服务端（工具箱 `zteplus-tool mcp` 仅转接路由器权限）。
> 5. **通用扩展平台（`v2.0.0` 正式版同发，插件标注 Beta）**。完整版多插件、Lite 单槽均支持本地常驻、冷启动与独立恢复。首版支持 RPKG v1（`v2.0.1` 扩展无环路宿主 DNS 桥 `RPKG_UPSTREAM_DNS` 与可选 `network.redirect_cidrs`，`v2.0.2` 扩展插件通知回环桥 `RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN`），按发布者与插件 ID 区分身份，宿主独立管理安装、授权和运行。参见[长期兼容设计](PLUGIN-ECOSYSTEM.md)、[宿主与风险授权](PLUGIN-DESIGN.md)、[包格式](RPKG-V1.md)和[面板与时间线](CONSOLE-AND-TIMELINE.md)。BE5100 已完成多插件与 5 款官方插件实机验证，其余机型按验证记录持续补测。
> 6. **硬件与固件证据**。固件归档提供静态线索，实机记录确定已验证的条件，执行前回读当前设备状态。参见[六机型性能基线与复测范围](DEVICE-VALIDATION.md)。
>
> **配套文档**：五端工具箱架构见 [`docs/design/COMPANION-ARCHITECTURE.md`](COMPANION-ARCHITECTURE.md)，API 与 MCP 契约见 [`docs/design/API-CONTRACT.md`](API-CONTRACT.md)，原厂底层调优设计见 [`docs/design/MCP-STOCK-TUNING-DESIGN.md`](MCP-STOCK-TUNING-DESIGN.md)，真机硬件档案见 [`docs/devices/README.md`](../devices/README.md)。

---

## 0. 执行摘要（TL;DR）

1. **零刷机增强路线**：**不刷机、不替换内核、不改只读 rootfs**，仅在 `/Plugin`（Lite 机型 `/status/zteplus-lite`）与可逆 CSP DB 表（`PluginInfo` / `QDCfg` / `owdpts`）落地，完整保留原厂 Wi-Fi 7、FFE/NPU 硬件加速、官方 Web/App 与 UU/玩辰游戏加速。
2. **三大工程红利（`4B8+` / `7B4+`）**：
   * **零侵入官方自启**：通过独立 `PluginInfo` 行（`StartMode=1`、`Status=2`、`Enable=1`）+ `/Plugin/apps/zteplus/` 在宿主命名空间开机自启（实测冷启动约 `boot+45s` 拉起），与独立 `/Plugin/apps/ssh32/` 及原厂 `uu`/`wanchen` 互不干扰；
   * **ROM 免费现代化工具链**：`4B8+` 内置 `/lxc/lxclower/bin/busybox` 为 **`BusyBox v1.35.0`（1.05 MiB，390+ applets）**，直接提供 `xzcat`、`taskset`、`ether-wake`、`ntpd`、`sha256sum`、`arping`、`flock`、`tc`、`sysctl`，**0 字节 `/Plugin` 开销**；
   * **纯标准库轻量化与零闪存磨损**：控制面以 CRC32 `xz` 压缩落盘，运行期日志、缓存、24h 曲线与诊断缓冲全部驻留内存 `tmpfs`，强守 **`≥ 2.5 MiB`（`2,621,440 B`）JFFS2 GC 底线**。
3. **关键真机实证结论**：
   * **FFE 共存与故障秒退**：原厂 `ip_forward=0` 下本地 DNS `REDIRECT` 与双口隔离原生可用；`4B8` `iptables 1.4.13` 对 `-i br0 -m mac` 规则按序号删链会返回 `EMLINK`，**必须按 `iptables -S` 完整 spec 匹配删除**；首崩清链实测 **0.14 s / 全清 0.26 s** 且完整保留 `ZTEPLUS_SEC_GUARD`；
   * **解除继承的 CPU0 亲和性限制**。启动脚本和 Go 主程序分别尝试使用系统允许的已在线核。旧实测中，固定 CPU1 相对固定 CPU0 的有线本机下行增幅分别为 [SR7110 单流 27.3%](../devices/SR7110.md)和 [SR7310 四流 34.4%](../devices/SR7310.md)。这两组对照不能用作双核并行增益或硬件转发指标。
   * **`cgroup v1` 与无 RTC 冷启动**：支持 `CONFIG_MEMCG=y` 的平台可实施 `memory.limit_in_bytes` 隔离；开机执行**单次前向 1970 时钟钳制 + SNTP 校时**（绝不在运行期回拨时钟，保障 DoT/DoH 与 TLS 校验正常且不触发原厂 `cspd` 延迟回写）。

---

## 1. 硬约束基线（以 SR7100 `4B8.8000` 为标准参考）

| 维度 | 实测硬边界 | 架构强制应对 |
|---|---|---|
| **CPU / 加密** | `ZX279133`，2×Cortex-A53 @ **1.0 GHz 固定**；**无 ARMv8 AES-CE/PMULL**（有 NEON+CRC32）；`MT7992` Wi-Fi IRQ 28 与 `NET_RX` **集中于 CPU0** | 控制面启动解锁全核心（`taskset 0xff` / `UnlockAllCPUs`）；无 AES-CE 机型 Go TLS 场景优先选用 ChaCha20-Poly1305（注：`SR7011` `ZX279129` 具备硬件 AES-CE） |
| **内存 / 无 Swap** | 512 MiB 物理 / 413 MiB MemTotal；**`CONFIG_SWAP=n`**；`4B8` 带载 `MemAvailable ≈ 249 MiB`（`nativeC` 仅 10.1 MiB） | 运行期常驻内存受控（`standard` `GOMEMLIMIT=64MiB`、`compact` `24MiB`、`pro` `128MiB`）；启用 `CONFIG_MEMCG=y` 平台支持 `cgroup v1` 隔离 |
| **持久存储** | `/Plugin` 30 MiB JFFS2，`4B8` 初始空闲约 **22.0 MiB**；**无物理 USB 口**；Foresee NAND 0 坏块 | `/Plugin` 只存 `xz (dict=4M, CRC32)` 静态包、压缩规则槽与配置；强守 **≥ 2.5 MiB JFFS2 GC 红线**；日志/流量历史/DNS 测速状态 **100% 落 `tmpfs`**；**禁止 SQLite** |
| **网络栈** | 有 `TUN`/`TAP`、`iptables 1.4.13` (`filter`/`nat`/`mangle`)、`REDIRECT`、`MARK`、`-m mac/state/iprange/multiport/connbytes`；**无 `TPROXY`/`nftables`/`ipset`/`raw`/`-m comment/owner/socket/conntrack`**；`-D <chain> <num>` 对 `-i br0 -m mac` 返回 `EMLINK` | 严禁 `TPROXY`/`nft`/`ipset`/`raw`/`-m comment` 与 `CONNMARK`；只用固定链名 `ZTEPLUS_*`；**删规则一律按 `iptables -S` 完整 spec 匹配删除** |
| **FFE/NPU & NAT** | 带载 `ip_forward=0` 仍由 FFE/NPU 转发；出向 NAT 为 ZTE `FULLCONENAT` | 保持原厂 `ip_forward=0` 不动；不动 `FULLCONENAT` 与原厂 `uuplugin`（`14554`/`16363`） |
| **时钟与自启** | **无 RTC**（冷启动时间停留在 1970，影响 TLS 与 DoT/DoH；反复回拨时钟会触发 `cspd` ~12 min 后延迟写 `/Plugin/db_tbl_cfg.xml`）；`4B8+`/`7B4+` 走 `PluginInfo`、`SR7011` 走 `QDCfg`、`E2631` 走 `owdpts` | 开机执行**单次前向 1970 时钟钳制 + SNTP 校时**；`zteplus` 与 `ssh32` 独立注册解耦 |
| **家庭宽带** | PPPoE/IPoE + **公网 IPv6（前缀动态）**；原厂已带 DDNS/WOL/UU/玩辰 | 保留原生 IPv6 加速与原厂能力；内建 IPv6 动态前缀后缀放行墙（`ipv6-guard`） |

---

## 2. 一键部署、两档复原与防变砖安全防线

通过独立五端工具箱 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）**（Windows / macOS / Linux / Android / iOS 未签名 IPA；内嵌 MIT Dropbear 2026.94 离线引导资产）提供全流程可逆操作：

### 2.1 标准开通流水线
```text
[Step 1 自动体检与冷备]
  连接自有路由器 Web（用户本机提供原厂管理员密码）→ 自动识别机型
  → 导出原厂 config.bin 并完成字节级往返校验（含 plain_size % 16 == 0 满块补零修复）
  → 落盘本机冷备库 / backups/<timestamp>-stock/
        │
[Step 2 一键开通临时 LAN Telnet (免手工编辑 XML)]
  离线生成含随机强口令的 Type-4 config-telnet.bin → 通过原厂 Web 导入并等待重启
        │
[Step 3 自动固化独立公钥 SSH + 锁静默升级]
  校验空间与 NAND 0 坏块 → 为当前用户新建唯一 Ed25519 密钥对（严禁共用私钥）
  → 部署独立持久 SSH（验通 SSH 后关闭明文 Telnet）→ 锁定静默升级开关
        │
[Step 4 部署 ZTEPlus 并校验健康]
  推送签名校验的 zteplus.xz（+ 根证书）→ 核验 SHA-256 与自启项
  → 校验 :22 / :9099 / FFE / 0 冲突 → 浏览器打开 http://192.168.5.1:9099
```

### 2.2 两档可控卸载与复原
1. **标准卸载（`standard`，保留 SSH）**：停服 → 清空全部 `ZTEPLUS_*` 防火墙链与 SideStore 规则 → 移除 `zteplus` 自启条目 → 删除 `/Plugin/zteplus` 与 `/Plugin/apps/zteplus` → 零残留体检。
2. **彻底还原原厂（`full`，单独二次确认）**：在标准卸载基础上，按基线清单精准移除工具箱创建的独立 SSH 目录、按原始值恢复静默升级开关并关闭新增明文 Telnet；默认保留宽带与 Wi-Fi（可选导入同固件冷备 `config.bin`）。

### 2.3 低变砖风险五道隔离
1. **只读硬件隔离**：严禁触碰 `mtd1`（引导）、`mtd2`（设备标签）、`mtd3`（Wi-Fi 校准）、`mtd6/7`（内核）、`mtd8/9`（只读 rootfs）；
2. **内存运行、断电归零**：iptables、日志、缓存与运行态全驻留 `tmpfs`；
3. **故障即退原厂直连**：首次异常退出或探活失败立即清空 DNS 接管规则恢复原厂直连（保留 `ZTEPLUS_SEC_GUARD`）；120 秒内失败 ≥3 次锁定安全模式；
4. **独立救援入口**：`ssh32` 与 `zteplus` 彻底解耦，配合 `.safe-mode` 逃生开关；
5. **冷备兜底**：极端情况下通过原厂 Web 导入同固件冷备 `config.bin` 或物理 Reset（仅重置 `/usercfg`，不保证清空 `/Plugin`）。

---

## 3. 四层系统架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ L3  宿主机工具箱与离线脚本 (companion/ ZTEPlus-Tool · tools/ Python CLI)     │
│   ZTEPlus-Tool (Win/macOS .zip/Linux/Android): 冷备库 · 离线 Dropbear SSH   │
│   安装/升级/两档复原 · ctl 命令行 · mcp Stdio 桥接           │
│   tools/: zte_cfg.py │ backup.py │ verify_backup.py │ health_check.py       │
├────────────────────────────────────────────────────────────────────────────┤
│ L2  设备侧控制面 (/Plugin/zteplus/bin/zteplus.xz → tmpfs 或 Direct-ELF)     │
│   监听: 192.168.5.1:9099 (仅 LAN · 登录限流 + zteplus_session + CSRF)       │
│   ┌───────────────────────────┐   ┌──────────────────────────────────────┐ │
│   │ 嵌入式离线 Web UI (Preact) │   │ /api/v1/mcp (Streamable HTTP MCP)    │ │
│   │ gzip ≤ 250 KiB · 零外链    │   │ 30 路由器工具(18读/12写)+3资源+审计   │ │
│   └───────────────────────────┘   └──────────────────────────────────────┘ │
│   核心子系统（纯 Go 标准库零第三方依赖）:                                    │
│   ① 1970 前向时钟钳制 + SNTP   ② dnsguard: 加密 DNS(DoT/DoH) + 零指针通用   │
│                                  隐私/恶意/追踪域名过滤 + 256 内网 Hosts    │
│   ③ 事务配置 + 分档本机快照    ④ 便携备份(明文 ZTEP0 / 加密 ZTEP1)          │
│   ⑤ 自更新(ZTEPSIG1 Ed25519 签名尾标 + 35s HTTP 423 只读试用窗口)           │
│   ⑥ hwprofile 动态硬件分档 + stocktune Level-3 凭证与两阶段自动回滚          │
│   ⑦ Watchdog + 30s 无冲刷 iptables 对账 + CPU 亲和性解锁                    │
│   ⑧ 内建管家: 流量与异常上传预警 / 按设备策略(UU共存) / 防蹭网推送 /         │
│               HA 桥接 / 安全护盾 / IPv6 后缀墙 / WOL / SideStore 10.7.0.1   │
│   ⑨ 按需抓包 netcap + wifi 跨芯片适配器(iw / wlanconfig+apstats)            │
├────────────────────────────────────────────────────────────────────────────┤
│ L1  防火墙与 DNS 数据面（保留原厂 ip_forward=0 与 FFE/NPU 硬件直连）        │
│   • ZTEPLUS_DNS_REDIR (nat PREROUTING) → :1054 / :1055（支持设备豁免）      │
│   • ZTEPLUS_DNS6_GUARD (ip6tables INPUT/FORWARD) → 防双栈 IPv6 DNS 逃逸     │
│   • ZTEPLUS_SEC_GUARD (filter INPUT) → 保护管理端口仅 LAN/lo 可达           │
│   • ZTEPLUS_IPV6_ALLOW (ip6tables FORWARD) → 动态前缀低 64 位后缀放行       │
├────────────────────────────────────────────────────────────────────────────┤
│ L0  原厂适配层 (零改动原厂二进制与只读 rootfs)                               │
│   4B8+/7B4+: PluginInfo 独立行 + /Plugin/apps/zteplus/ + BusyBox v1.35.0    │
│   SR7011 2B4+: QDCfg + uuplugind（保护 /Plugin/ybb/）+ Direct-ELF 紧凑档    │
│   E2631 7B6+/8B8+: owdpts 文本挂钩 + /status/zteplus-lite (Lite Beta)       │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. `hwprofile` 动态硬件分档矩阵

单个静态 `aarch64` 二进制在启动 `< 5ms` 内探测 `/proc/capability/boardtype`、`/proc/meminfo`、`/Plugin` 与网口/USB/Wi-Fi，自动归档：

| 资源项 | `compact`（256 MiB，如 `SR7011`） | `standard`（512 MiB，如 `SR7100`/`SR7110`/`SR7310`） | `pro`（1 GiB，如 `SR7410`） | `ultra`（2 GiB+ 预留） |
|---|---:|---:|---:|---:|
| 运行布局 | Direct-ELF（直跑 `/Plugin`） | `tmpfs`（`64 MiB`） | `tmpfs`（`96 MiB`） | `tmpfs` |
| 核心 `cgroup v1` 限额 | `64 MiB` | `128 MiB` | `256 MiB` | `512 MiB` |
| 控制面 `GOMEMLIMIT` | `24 MiB` | `64 MiB` | `128 MiB` | `192 MiB` |
| 插件池默认预算 | `16 MiB` | `32 MiB` | `96 MiB` | `192 MiB` |
| 通用域名过滤上限 / 闪存预算 | `250,000` / `8 MiB` | `800,000` / `8 MiB` | `1,500,000` / `14 MiB` | `2,000,000` / `16 MiB` |
| DNS 缓存条目 / 字节上限 | `4,096` / `2 MiB` | `8,192` / `4 MiB` | `24,576` / `12 MiB` | `32,768` / `16 MiB` |
| 本机配置快照上限 | `3 份` / `384 KiB` | `5 份` / `512 KiB` | `10 份` / `2 MiB` | `16 份` / `4 MiB` |

上表按 [`hwprofile.LimitsForTier`](../../src/zteplus/internal/hwprofile/hwprofile.go) 列出默认值。旧版 `.cpk` 插件池还受配置与分档安全上限约束。实际启动须读取生效限额和当前余量。`compact` 下主程序直接从持久区运行，临时文件仍使用 32 MiB 内存盘。Lite 有独立布局，不套用同为 256 MiB 的 `compact` 预算。

> **`stocktune` Level-3 凭证门禁**：Level-1 只读遥测随时可用；Level-3 写操作强制校验由 `ZTEPlus-Tool` 经 SSH 签发的 `stock-tuning-attestation.json`（绑定 `SchemaVersion=1`、64 位冷备 `BackupSHA256`、`SSHVerified=true` 与实时固件号，固件升级自动失效），首次原厂基线与最近 20 条记录落盘 `stock-tuning-journal.json`（硬限 `32 KiB`），每次写入支持两阶段就绪感知自动回滚。详见 [`docs/design/MCP-STOCK-TUNING-DESIGN.md`](MCP-STOCK-TUNING-DESIGN.md)。

---

## 5. `ZTEPlus-Lite (Beta)` 轻量架构（无 `/Plugin` 机型）

面向缺少独立 `/Plugin` 分区与 `PluginInfo` 自启表的 256M/512M 机型，同时提供 **32 位 ARMv5 软浮点**（`ZXHN E2631` / `ZXHN E2633` / `ZXSLC SR6105`）与 **64 位 ARM64**（`ZXSLC SR6110` / `ZXSLC SR6211`）两套构建：

| 分级（`SupportTier()`） | 目标机型特征 | 驻留路径与组件 | 能力边界 |
| --- | --- | --- | --- |
| **`tier1_config`**（`NoPluginPlatform: true`） | 128M RAM 或无可用自启守护的机型（如 `SR6001_T` / `E2631_T`） | 仅宿主机 `ZTEPlus-Tool` | Type-4 `config.bin` 冷备往返校验、开关 Telnet、导入纯净备份还原 |
| **`lite_beta`**（`NoPluginPlatform: true` + `LitePlatform: true`） | 无 `/Plugin` 轻量增强机型（ARMv5：`E2631`/`E2633`/`SR6105`；ARM64：`SR6110`/`SR6211`） | `/owdptsplugin/bin/owdpts` + `/status/zteplus-lite/`（`E2633` 为 `/tmpapp/net/pluginDaemon` + `/tmpapp/permanent/zteplus-lite/`，严守可用空间 `≥ 2.50 MiB`）+ `/tmp/zteplus-lite`（`tmpfs`） | 静态 `dropbear-arm5.xz` / `dropbear-arm64.xz` 持久公钥 SSH + `zteplus-lite-{arm5,arm64}.xz`（双核解锁、1970 时钟护栏、严格无 `'unsafe-inline'` CSP、`:1055` DoT/DoH/UDP DNS、旁路 Split-DNS、通用隐私域名过滤与一键清空/定时自动刷新、`/proc` 流量遥测、单设备暂停与 `bypass_macs`、LAN Hosts、WOL、原厂 UU 安全暂停、单槽 `.rpkg` 扩展与 `:9099` 离线控制台）；**不支持 AI MCP、原厂无线与 FFE 调优** |
| **`full`**（Tier 2，默认） | ARM64 `/Plugin` 机型（详见 [`docs/COMPATIBILITY.md`](../COMPATIBILITY.md)） | `/Plugin/apps/{ssh32,zteplus}/` + `/Plugin/zteplus/` + `/var/run/zteplus`（或 Direct-ELF） | 完整 `ZTEPlus` 控制台、加密 DNS 与通用域名过滤、管家、AI MCP、`hwprofile` 与 `stocktune` |

**`cmd/zteplus-lite` 关键工程约束**：
- **纯 Go 标准库极简依赖**：禁用重型反射与模板包，自备轻量 HTTP/JSON/gzip/DNS 实现；内嵌 UI（`ui.html` + `app.js` + `app.css`）硬限 `≤ 32 KiB`；
- **双架构静态编译与签名**：ARMv5（`CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5`，零 `PT_INTERP`、零 VFP/NEON）与 ARM64（`GOARCH=arm64`）压缩前追加 80 字节 `ZTEPSIG1` Ed25519 签名尾标，经 `xz -9 --lzma2=dict=2MiB --check=crc32` 压缩后硬限 **`≤ 1.65 MiB`（`1,730,150 B`）**；
- **配套离线 SSH**：`companion/core/workflow/assets/dropbear-{arm5,arm64}.xz`（Dropbear `2026.94` MIT-style + 静态链接 `musl libc` MIT），由 [`tools/build_dropbear_arm5.sh`](../../tools/build_dropbear_arm5.sh) 与 [`tools/build_dropbear_arm64.sh`](../../tools/build_dropbear_arm64.sh) 可复现构建。详见 [`docs/devices/README.md`](../devices/README.md)。

---

## 6. 远期探索方向（独立安全门禁）

在保持零刷机主线稳定的前提下，仅面向具备串口救砖、二级 U-Boot TFTP 与全片冷备条件的开发者社区跟踪以下探索：
- **LXC 沙箱工作区**：利用 `4B8+` 原厂 `lxc-start` + `veth`/`NET_NS`/`MEMCG` 在不触碰只读 rootfs 下运行现代工具链；
- **开源主线内核生态**：跟进社区 `ZX279133` 等芯片的主线 Linux 与开源路由系统进展。
