# ZTEPlus v1.0.0 总体架构设计

> **文档状态**：ZTEPlus `v1.0.0` 架构定稿（聚焦 `V1.0.0.4B8.8000+`，开源 GPL-3.0）。
> **核心架构原则**：
> 1. **开源与内核解耦**：项目整体以 **GPL-3.0** 开源发布，控制面零第三方依赖，并通过统一 `CoreDriver` 保持代理数据面内核可插拔；
> 2. **固件基线聚焦 `4B8+`**：聚焦中兴原厂 **`V1.0.0.4B8.8000+`**（首发巡天 BE5100 / ZXSLC SR7100），充分利用 4B8 官方 `PluginInfo` 独立自启机制与 ROM `BusyBox 1.35.0`，不再背负旧代 `3B7` 历史兼容包袱；
> 3. **实测拍板的数据面与默认核心**：默认采用自编译无 SQLite 的 **`meow-rs` 0.31.1**（`4.85 MiB xz` / `12.88 MiB` 带载 RSS / 无 RTC 1970 冷启动正常），保留 `mihomo-lite-lowmem` 为 `CoreDriver` 第二实现；默认 **`hybrid` 模式在保持原厂 `ip_forward=0` 下采用 TCP `REDIRECT` + 解耦双口 DNS `REDIRECT`（`:1054` 真 IP / `:1055`→`:1053` Fake-IP）+ QUIC `UDP/443 REJECT` 回落 TCP**（`tun0` 外部 UDP 转发留作显式可选档），并支持一键切换模式；
> 4. **代理与 DNS / 去广告彻底解耦**：控制面内建 `dnsguard` 80 万级零指针压缩去广告引擎、39 上游 DNS 优选与内网 Hosts，即使关闭代理核心（`bypass` / `explicit` 模式）仍可独立生效；同时提供全屋设备分流、实时流量与 PCDN 预警、防蹭网推送、Home Assistant 桥接、原厂 UU/玩辰共存、SideStore `10.7.0.1` 局域网反射器与原生 29 工具 Streamable HTTP MCP 服务端；
> 5. **NAS 远程能力预留**：完整预留 `.cpk` 插件槽位与内建 `ipv6-guard` / `wol-pro`，默认不预装重型远程组件以保持最大 `/Plugin` 闪存与内存余量，需要时按需安装。
>
> **配套文档**：插件规范见 [`docs/PLUGIN-DESIGN.md`](PLUGIN-DESIGN.md)，四端工具箱架构见 [`docs/COMPANION-ARCHITECTURE.md`](COMPANION-ARCHITECTURE.md)，API 与 MCP 契约见 [`docs/API-CONTRACT.md`](API-CONTRACT.md)。

---

## 0. 执行摘要（TL;DR）

1. **两阶段演进路线**：
   * **Phase 1（安全官方增强 · `ZTEPlus` on `4B8+`，已交付 `v1.0.0`）**：**不刷机、不替换内核、不改只读 rootfs**，仅在 `/Plugin` 与可逆 CSP DB 表 `PluginInfo` 落地，完整保留 MT7992 Wi-Fi 7、原厂 FFE/NPU、原厂 Web/APP 与 UU/玩辰游戏加速。
   * **Phase 2（深度定制演进 · 远期）**：分 **Phase 2A（零刷机过渡：4B8 独立 LXC 容器工作区）** → **Phase 2B（ZX279133 深度定制 ImmortalWrt/OpenWrt，需串口 + 二级 U-Boot TFTP + 全盘备份门禁）**，解锁 Linux 6.12+/6.18+、`nftables`/`TPROXY`/`eBPF(dae)`/`ZRAM`/`BBR`/`内核 WireGuard`/`~60 MiB UBIFS`。
2. **聚焦 `4B8+` 带来的三大工程红利**：
   * **零侵入官方自启**：通过独立 `PluginInfo` 行（`StartMode=1`、`Status=2`、`Enable=1`）+ `/Plugin/apps/zteplus/` 在宿主命名空间开机自启（实测冷启动 `boot+45.1s` 拉起），与独立 `/Plugin/apps/ssh32/` 及原厂 `uu`/`wanchen` 互不干扰。
   * **ROM 免费现代化工具链**：`4B8` 内置 `/lxc/lxclower/bin/busybox` 为 **`BusyBox v1.35.0`（1.05 MiB，390+ applets）**，直接提供 `xzcat`、`taskset`、`ether-wake`、`ntpd`、`sha256sum`、`arping`、`flock`、`runsv`、`tc`、`sysctl`，**0 字节 `/Plugin` 开销**。
   * **`xz (dict=4 MiB)` 与 `meow-rs` 释放充足闪存净余空间**：实测自编译无 SQLite 的 **`meow-rs` 0.31.1** 仅 **`12.46 MiB raw / 4.85 MiB xz`**（对比 `mihomo-lite-lowmem` `33.25 MiB raw / 8.17 MiB xz` **直省 3.32 MiB 闪存**，冷解压仅 `1.85 s / 峰值 16.74 MiB`，带载 RSS 仅 `12.88 MiB` 省 54%）。在 `22.0 MiB` 空闲中强守 `≥ 2.5 MiB` JFFS2 GC 红线后，仍有充足余量支持 80 万级分槽去广告、本机配置快照与按需 `.cpk` 插件；`64 MiB tmpfs` 亦可同时容纳两份 `meow-rs` 解压体（`2×12.46 MiB`），支持先解压冒烟再原子切换升级。
3. **关键真机实证结论**：
   * **FFE 共存与故障秒退**：原厂 `ip_forward=0` 下 TCP `REDIRECT`（197–248 Mbps）与角色 1/2 并发双口 DNS（142 查询 0 串缓存）原生可用，而 `br0 → tun0` 外部 UDP 转发在 `ip_forward=0` 下被内核阻止；4B8 `iptables 1.4.13` 对 `-i br0 -m mac` 规则按序号删链会返回 `EMLINK`，**必须按 `iptables -S` 完整 spec 删除**；首崩清链实测 **0.14 s / 全清 0.26 s** 且完整保留 `ZTEPLUS_SEC_GUARD`；cgroup v1 `memory.limit_in_bytes` 实测生效。
   * **代理核心对比实测**：`meow-rs` 0.31.1 在体积（4.85 vs 8.17 MiB）、冷解压（1.85s/16.74M vs 3.40s/37.62M）、常驻内存（12.88 vs 27.87 MiB）、默认调度 CPU（-20%）与 **1970 无 RTC 冷启动（唯一不 panic）** 全面胜出，Clash YAML / file+HTTP `proxy-providers` / `.mrs` / Fake-IP & 真 IP / 9 个 zashboard REST 端点与原地热重载全部通过。

---

## 1. 社区同类项目对标与架构取舍

结合中兴及开源路由器增强社区的实践经验，本项目在设计上明确吸收成熟范式并规避已知坑位：

| 标杆项目 / 社区生态 | 本项目吸收的精华 | 明确规避的坑位 |
|---|---|---|
| **华硕梅林 KoolCenter (`rogsoft`/`fancyss`)** | `.valid` 平台门禁、`manifest.json`、≥2.5 MiB JFFS2 预留、独立 `uninstall.sh` | `skipd` 中心库单点损坏、ASP 桌面 UI、非原子覆写、`usb2jffs`（BE5100 无 USB） |
| **小米生态 (`xmir-patcher`/`auto_ssh`/`MixBox`)** | 危险操作留宿主机工具侧、自愈看门狗、逃生文件 `.safe-mode` | 强依赖 UCI/procd |
| **中兴社区 (`zte-sr7410`/`zte-sr7420`/`ZTE-Stat_Max`/恩山 LXC)** | 字节比对还原、Type-4 兜底、**上下行比/PCDN 异常预警**；采用更干净的 4B8 独立 `PluginInfo` 替代劫持 `dlspeed`/`gamespeederv3` | 依赖易失效工厂 `webFac`；覆盖原厂插件导致冲突 |
| **通用轻量工具 (`ShellCrash`/`Lucky`/`nikki`/`meow-rs`/`EasyTier`/`SmartDNS`)** | ShellCrash 多档降级模式；单二进制+移动 Web；紧凑内存去广告替代重型 AdGuard Home；Rust 轻核 `meow-rs` | 闭源臃肿组件；无标准 HTTP/MCP API；AGH 高内存 + SQLite 磨损 NAND |
| **ZX279133 固件社区 (`sr7100-openwrt`/`cnjn`/`sr7410-openwrt`)** | Phase 2B 吸收 Linux 6.12+/6.18+、`mt76` 原生 EEPROM、开源 NPU、沙箱 `multiapd` 保留 EasyMesh、~60 MiB UBIFS | Phase 1 绝不刷机；Phase 2B 无串口/TFTP 实测绝不盲刷 |

---

## 2. 硬约束基线（SR7100 / 4B8.8000 真机约束）

| 维度 | 实测硬边界 | 架构强制应对 |
|---|---|---|
| **CPU / 加密** | ZX279133，2×Cortex-A53 @ **1.0 GHz 固定**；**无 ARMv8 AES-CE/PMULL**（有 NEON+CRC32）；MT7992 Wi-Fi IRQ 28 与 `NET_RX` **100% 在 CPU0** | 代理进程通过 `sched_setaffinity` **强绑 CPU1**；节点优选 **ChaCha20-Poly1305**；TCP 走内核 `REDIRECT`（仅 0.14 核） |
| **内存 / 无 Swap** | 512 MiB 物理 / 413 MiB MemTotal；**`CONFIG_SWAP=n`**；4B8 带载 `MemAvailable ≈ 249 MiB`（`nativeC` 仅 10.1 MiB） | 整套增强（tmpfs + 常驻 RSS）目标 **≤100 MiB**；启用 `CONFIG_MEMCG=y` cgroup v1 内存硬限（默认 128 MiB），OOM 隔离绝不影响 `cspd`/`mt_wifi` |
| **持久存储** | `/Plugin` 30 MiB JFFS2，4B8 初始空闲约 **22.0 MiB**；**无物理 USB 口**；Foresee NAND 0 坏块 | `/Plugin` 只存 `xz (dict=4M, CRC32)` 静态包、压缩规则槽与配置；强守 **≥2.5 MiB JFFS2 GC 红线**；日志/订阅/流量历史/DNS 测速状态 **100% 落独立 64M tmpfs**；**禁止 SQLite** |
| **网络栈** | 有 `TUN`/`TAP`、`iptables 1.4.13` (`filter`/`nat`/`mangle`)、`REDIRECT`、`MARK`、`-m mac/state/iprange/multiport/connbytes`、策略路由；**无 `TPROXY`/`nftables`/`ipset`/`raw`/`-m comment/owner/socket/conntrack`**；`-D <chain> <num>` 对 `-i br0 -m mac` 返回 `EMLINK` | 严禁 `TPROXY`/`nft`/`ipset`/`raw`/`-m comment` 与 `CONNMARK`；只用固定链名 `ZTEPLUS_*` 与安全高位 `fwmark 0x00100000/0x00100000`；**删规则一律按 `iptables -S` 完整 spec 匹配删除** |
| **FFE/NPU & NAT** | 带载 `ip_forward=0` 仍由 FFE/NPU 转发（实证 `ip_forward=0` 下本地 `REDIRECT` 全通，但 `br0 → tun0` 外部 UDP 转发被阻）；出向 NAT 为 ZTE `FULLCONENAT`；`switch.ko` 白名单不含 `tun0`；`pref 1 table.csp_lan` 仅含 LAN | 默认 `hybrid` 保持 `ip_forward=0` 不动，走 TCP `REDIRECT` + 双口 DNS `REDIRECT` + QUIC `UDP/443 REJECT` 回落 TCP；不动 `FULLCONENAT`；策略路由预留 **`pref 100 / table 1000`**（仅显式开启 `tun_only` 档时使用） |
| **时钟与自启** | **无 RTC**（1970 冷启动会触发 `mihomo` `xhttp.init` 100% panic，而 `meow-rs` 正常启动；反复回拨时钟会触发原厂 `cspd` ~12 min 后延迟写 `/Plugin/db_tbl_cfg.xml`）；4B8 走 `PluginInfo` + `/Plugin/apps/<id>/` | 默认核心采用 `meow-rs` 消除冷启动 panic 单点，开机仍执行**单次前向 1970 时钟钳制 + SNTP 校时**（保障 REALITY/TLS 正确性且不在运行期回拨时钟）；`zteplus` 与 `ssh32` 独立注册解耦 |
| **家庭宽带** | PPPoE CGNAT 私网 IPv4 + **公网 IPv6（前缀动态）**；4B8 已带原生 DDNS/WOL/UU/玩辰 | 保留原生 IPv6 加速与原厂能力；内建 IPv6 动态前缀后缀放行墙（`ipv6-guard`）与自托管远程 `.cpk` 插件槽位 |

---

## 3. 两阶段演进总览（Phase 1 → Phase 2A → Phase 2B）

```mermaid
flowchart LR
    subgraph P0["基线层 (已完成)"]
        B0["4B8.8000 实机基线 + 独立 SSH<br/>静默升级闭锁 + 原厂冷备校验<br/>ZTEPlus-Tool & tools/ CLI"]
    end

    subgraph P1["Phase 1: 零刷机开源增强 ZTEPlus v1.0.0 (4B8+ 专用)"]
        P1A["控制面与数据面底座<br/>纯标准库 Go + meow-rs 热重载<br/>解耦双口 DNS 与 80 万级去广告"]
        P1B["家庭管家、快照与自更新<br/>设备分流 · PCDN/防蹭网 · HA · SideStore<br/>5 槽快照 · ZTEPSIG1 35s 只读试用"]
        P1C["AI/MCP 生态与插件扩展<br/>29 工具路由器 MCP + 5 工具箱本地桥<br/>.cpk 扩展中心 · 多机型预留"]
        P1A --> P1B --> P1C
    end

    subgraph P2["Phase 2: 深度定制演进 (远期 · 独立安全门禁)"]
        P2A["Phase 2A (零刷机过渡)<br/>4B8 独立 LXC 容器工作区<br/>独立 veth/netns + 现代用户态"]
        P2B["Phase 2B (深度定制固件)<br/>ZX279133 ImmortalWrt/OpenWrt<br/>Linux 6.12+/6.18+ · nft/TPROXY/dae<br/>ZRAM · BBR · 内核WG · 60MiB UBIFS"]
        P2A --> P2B
    end

    B0 --> P1A
    P1C -.->|"稳定运行后按需探索"| P2A
```

---

## 4. Phase 1 详细架构设计（`ZTEPlus` on `4B8+`）

### 4.0 面向社区的一键部署、快速还原原版与防变砖安全保障

本项目定位为 **面向社区普通用户的零刷机开源增强工具**，提供可独立使用的四端图形工具箱 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）**（Windows / macOS / Linux / Android，不含 iOS；内嵌 MIT Dropbear 2026.94 与离线资产）以及 PC 侧零依赖 Python 编排脚本 **`tools/zteplus_setup.py`**，形成 **“10 分钟无痛开通 + 3 分钟可逆复原”** 闭环：

#### 一键快速开通流水线（`ZTEPlus-Tool` / `tools/zteplus_setup.py install`）
```text
[Step 1 自动体检与冷备]
  连接路由器 Web → 验证机型(SR7100/4B8+) → 自动导出原厂 config.bin 并校验往返一致
  → 落盘至本机冷备库 / backups/<timestamp>-stock/ (原版复原凭证)
        │
[Step 2 一键开通临时 Telnet (免手工编辑 XML)]
  离线生成含随机强口令的 Type-4 config-telnet.bin
  → 通过原厂 Web 导入并等待重启 (约 1 分钟)
        │
[Step 3 自动固化独立 SSH + 锁静默升级]
  连接 LAN Telnet → 检查 /Plugin 空间与 NAND 0 坏块
  → 为当前用户现场生成唯一 Ed25519 密钥对 (严禁共用私钥!)
  → 部署独立 /Plugin/ssh32/ + /Plugin/apps/ssh32/ + PluginInfo 行，可选闭锁 4 项静默升级开关并关闭临时 Telnet
        │
[Step 4 部署 ZTEPlus 与向导初始化]
  推送 zteplus.xz + meow-rs.xz (+ 可选 zashboard / 规则集 / CA 证书) → 核验 SHA-256 → 注册独立 PluginInfo 行
  → 唤醒服务 → 自动健康检查验证 :22 / :9099 / FFE / 0 冲突 → 浏览器打开 http://192.168.5.1:9099
```

#### 一键快速恢复原版流水线（`ZTEPlus-Tool` / `tools/zteplus_setup.py restore-stock`）
提供 **两档可控卸载**，默认**按安装变更记录精确撤销**（避免整包回导 `config.bin` 意外覆盖安装后用户新建的 Wi-Fi/WAN 设置），且绝不误删原厂插件（`uu`/`wanchen`）或安装前已存在的独立 SSH：
1. **标准卸载（`standard`，保留 SSH 便于继续维护）**：停服 → 清空全部 `ZTEPLUS_*` 防火墙链、SideStore 规则与 `ip rule pref 100` → 删除 `PluginInfo` 中 `zteplus` 行并 `DB save` → 删除 `/Plugin/zteplus` 与 `/Plugin/apps/zteplus` → 复跑体检验明零残留。
2. **完整回退原厂状态（`full`，单独二次确认）**：在标准卸载基础上，按安装前基线清单精确移除本工具创建的 `/Plugin/ssh32` 与 `/Plugin/apps/ssh32`、按需恢复静默升级开关与关闭新增明文 Telnet（最后一步才撤离救援入口）；仅在用户明确选择时才整包导回冷备的原厂 `config.bin`。

#### Phase 1 低变砖风险防线（五道物理与软件隔离）
> **安全边界说明**：Phase 1 全程不刷写任何引导、内核、射频校准或只读根分区，大幅降低硬件变砖风险（非绝对零风险承诺；具体保修口径以厂商政策为准）。
1. **只读硬件隔离**：原厂 `/` 根文件系统为只读挂载（`ro`）；Phase 1 严禁触碰 `mtd1`（BTL 引导）、`mtd2`（设备身份 TLV）、`mtd3`（Wi-Fi 射频校准）、`mtd6/7`（双内核）、`mtd8/9`（双 rootfs）。所有改动严格局限在专为插件设计的 `/Plugin`（`mtd10`）与可逆数据库表 `PluginInfo`（`/usercfg` `mtd4`）。
2. **内存运行、断电归零**：iptables、策略路由、代理进程、缓存与日志全部驻留内存（`64 MiB tmpfs`），不改写原厂启动脚本或内核镜像。
3. **首次故障即秒退原厂直连**：核心首次异常退出或探活失败时**立刻清空代理接管规则、恢复原厂 DNS 与直连**，再尝试拉起；120 秒内失败 ≥3 次则锁定安全模式停止重试（同时保留 `ZTEPLUS_SEC_GUARD`）。
4. **独立救援入口**：`/Plugin/apps/ssh32/` 与 `zteplus` 彻底解耦，配合 `.safe-mode` 逃生开关，异常时可快速登录清理。
5. **配置回导与离线冷备兜底**：极端情况下可通过原厂 Web 恢复冷备 `config.bin` 或物理 Reset 重置 `/usercfg`（注意物理 Reset 仅重置用户配置，不保证清空 `/Plugin`）；建议本地离线妥善保存原厂备份包。
*(注：涉及真正刷写 MTD 闪存与变砖风险的仅是远期 **Phase 2B 定制 OpenWrt 固件**，与 Phase 1 物理隔离，且设置了强制串口 + 二级 U-Boot TFTP 救砖演练前置门禁。)*

---

### 4.1 四层系统架构

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ L3  宿主机工具箱与 CLI 工具 (companion/ ZTEPlus-Tool · tools/ Python CLI)   │
│   ZTEPlus-Tool (Win/macOS/Linux/Android): 冷备库 · 离线 Dropbear SSH 引导   │
│   安装/升级/两档复原 · ctl 命令行 · mcp Stdio 桥接 (+5 个本地工具)           │
│   tools/: backup.py │ verify_backup.py │ health_check.py │ zteplus_setup.py │
├────────────────────────────────────────────────────────────────────────────┤
│ L2  设备侧控制面 (/Plugin/zteplus/bin/zteplus.xz → tmpfs 纯标准库静态 Go)   │
│   监听: 192.168.5.1:9099 (仅 LAN · 登录限流 + zteplus_session + CSRF)       │
│   ┌───────────────────────────┐   ┌──────────────────────────────────────┐ │
│   │ 嵌入式离线 Web UI (Preact) │   │ /api/v1/mcp (Streamable HTTP MCP)    │ │
│   │ 总 gzip ≈191 KiB 零外链    │   │ 29 路由器工具(18读/11写)+3资源+审计   │ │
│   │ 代理/DNS/去广告/设备/维护  │   │ /panel/ → zashboard 预gzip直出与反代  │ │
│   └───────────────────────────┘   └──────────────────────────────────────┘ │
│   核心子系统 (16 个内部包，纯标准库零第三方依赖):                             │
│   ① 1970 时钟钳制 + SNTP      ② dnsguard: 解耦双口 DNS(:1054/:1055) +       │
│                                  80 万级零指针去广告(16槽/17预设) + 39上游   │
│   ③ 事务配置 + 5 槽本机快照    ④ 便携备份(明文 ZTEP0 / 加密 ZTEP1，兼容.cspd) │
│   ⑤ 自更新(ZTEPSIG1 内嵌验签 + 1×硬链接 + 35s HTTP 423 只读试用窗口)         │
│   ⑥ Watchdog + 单层 cgroup v1 128M 硬限 + CPU1 绑核 + 30s iptables 对账     │
│   ⑦ 内建管家: 实时流量与PCDN预警 / 按设备策略(含UU共存) / 防蹭网推送 /       │
│               HA 桥接 / 安全护盾 / IPv6后缀墙 / WOL / SideStore 10.7.0.1     │
│   ⑧ .cpk 插件引擎 + 按需抓包 netcap                                         │
├────────────────────────────────────────────────────────────────────────────┤
│ L1  可插拔代理数据面 (/var/run/zteplus 独立 64M tmpfs 运行区)                │
│   CoreDriver 统一抽象:                                                       │
│   ├─ 默认主力: meow-rs 0.31.1 (Rust · MIT · 4.85 MiB xz · 12.88 MiB RSS)    │
│   └─ 兼容备选: mihomo-lite-lowmem (Go · GPL-3.0 · 8.17 MiB xz · 按需切换)    │
│   核心能力: 20–50ms 原地热重载 · 3核心+16自定义 .mrs 规则库 · 4槽双跳代理链  │
│             Clash 多源订阅 · VLESS/REALITY/Hysteria2/Trojan/SS/VMess        │
├────────────────────────────────────────────────────────────────────────────┤
│ L0  4B8+ 原厂适配层 (零改动原厂二进制与只读 rootfs)                          │
│   PluginInfo 独立行 (StartMode=1) + /Plugin/apps/zteplus/ (独立于 ssh32)    │
│   ROM BusyBox 1.35.0 (/lxc/lxclower/bin/busybox) · FFE/NPU · FULLCONENAT    │
└────────────────────────────────────────────────────────────────────────────┘
```

### 4.2 数据面架构（全屋分流 + 解耦 DNS/去广告 + UU 共存 + SideStore）

#### 4.2.1 四种一键切换模式（安全递进）

| 模式 | 行为 | 适用场景 |
|---|---|---|
| `bypass`（直连旁路） | 清空代理接管链与 `pref 100`（**保留 `ZTEPLUS_SEC_GUARD`**），全屋回归原厂 FFE/NPU；若启用了去广告 / DNS 优选 / 内网 Hosts，仍可**独立保留 `ZTEPLUS_DNS_REDIR → :1054`** 生效（零代理核心进程） | 日常仅需去广告与 DNS 优选 / 故障排查 / 安全模式自动兜底 |
| `explicit`（显式代理） | 不改流量转发链，开放 `192.168.5.1:7890` mixed 代理端口；同样支持 `:1054` DNS / 去广告独立生效 | 极端保守 / 单设备手工指定代理 |
| **`hybrid`（默认主力模式）** | **保持原厂 `ip_forward=0`**：DNS (`:53`) 按角色 `REDIRECT` 至独立解析端口（`:1055`→核心 `:1053` Fake-IP / `:1054` 真 IP 去广告与优选）+ TCP → `nat REDIRECT :7892` + 默认阻断代理设备 QUIC `UDP/443 REJECT` 回落 TCP（普通 UDP 直通原厂 FFE/NPU） | **主力全屋模式**（实测 TCP 238–248 Mbps，无需改 `ip_forward=0`）；**跳过代理的设备/流量直通原厂 FFE/NPU**，角色 1 命中的 `DIRECT` 走「核心直连」 |
| `tun_only`（可选 TUN 档） | TCP `REDIRECT` + 外部 UDP 经 `fwmark 0x00100000 / pref 100 / table 1000` 进 `system TUN`（实测需显式开启 `ip_forward=1`，退出时按标记文件自动恢复 `0`） | 仅需代理外部 UDP（如非 QUIC UDP 应用）时手动开启的进阶档 |

> 生产构建永久剔除 `gVisor`（真机实测仅 5.2 Mbps + 9.5% 重传）。界面与日志统一明确区分 **「原厂硬件直连」「核心直连」「代理出口」** 与 **「仅 IPv4 透明代理」** 口径。

#### 4.2.2 全屋包路径、分角色 DNS 防断网与原厂 `0xfe` / UU 和平共存

| 设备角色（`-m mac` 匹配，无需 `ipset`） | DNS 策略（TCP/UDP 53 独立入口） | TCP / UDP 流量路径 | 典型设备与说明 |
|---|---|---|---|
| **角色 1：智能分流 + 去广告（`smart`，默认）** | 控制面 `:1055`（广告过滤 + 内网 Hosts → 代理核心 `:1053` Fake-IP `198.18.0.0/16`） | `ZTEPLUS_TCP_REDIR` +（`tun_only` 下 `ZTEPLUS_UDP_MARK`）→ 代理核心 | 手机 / 电脑 / Apple TV（命中 `DIRECT` 规则时走「核心直连」，并非原厂 FFE 直通） |
| **角色 2：仅去广告 · 纯国内直连（`adblock_only`）** | **独立真实 IP 入口 `:1054`**（广告域拦截 + 内网 Hosts + 优选上游，返回真实 A/AAAA，**绝不返回 Fake-IP**） | **完全跳过代理链** → 原厂转发 + FFE/NPU 满速 | 家人手机 / 智能电视（同一域名与角色 1 并发查询不串缓存） |
| **角色 3：纯净直连 / UU 游戏共存（`direct_clean`）** | 保持原厂 DNS（跳过 `:53` 接管） | **完全跳过代理链** → 原厂 UU/玩辰 + FFE 零延迟 | PS5 / Switch / 电竞 PC |
| **角色 4：全局代理（`global`）** | 控制面 `:1055` → 代理核心 `:1053`（Fake-IP） | 全部接管至代理核心 | 特定调试设备或外区机顶盒 |

```text
包路径与防冲突防线:
  [1] DNS (:53 TCP/UDP) → ZTEPLUS_DNS_REDIR (-i br0，优先于普通 TCP/UDP 接管，且互不抢包):
      • 角色 3 直接 RETURN（走原厂 dnsmasq）；
      • 角色 2（以及 bypass/explicit 下启用 DNS 功能的全部受管设备）→ REDIRECT :1054（真 IP，不发 198.18.0.0/16）；
      • 角色 1 / 4（hybrid/tun_only 核心就绪后）→ REDIRECT :1055（广告过滤 + Hosts → 核心 :1053 Fake-IP）；
      • 不杀原厂 53 dnsmasq，不拦路由器本机 OUTPUT，零环路；可选阻断公网 DoT (TCP/853)。
  [2] TCP → ZTEPLUS_TCP_REDIR (-i br0 -p tcp，跳过 :53 / LAN / 私网 / 角色 2 / 角色 3 / 端口映射)
            → REDIRECT :7892
  [3] UDP → ZTEPLUS_UDP_MARK (-i br0 -p udp，先判 -m mark ! --mark 0/0xffffffff -j RETURN 保护原厂 0xfe prohibit！
                              再跳过 :53 / LAN / 私网 / 角色 2 / 角色 3 / 原厂 UU 端口 14554,16363)
            → -j MARK --set-xmark 0x00100000/0x00100000
            → pref 100 fwmark 0x00100000/0x00100000 lookup 1000 → default dev tun0 (仅 tun_only 档)
  [4] Fake-IP 防泄漏兜底:
      • ZTEPLUS_FWD_GUARD: FORWARD -o ppp0 -d 198.18.0.0/16 -j REJECT（防止角色切换或核心重启后的残留假地址发往公网）。
  [5] SideStore 局域网回环反射器 (按需启用，不改全局 ip_forward):
      • 轻量 sidestore TUN (10.7.0.1/32) + 仅针对 br0/sidestore 的接口级转发与两条精确 FORWARD ACCEPT 规则。
```

**关键防冲突守则**：
1. 绝不用 `auto_route`/`auto_redirect`、`TPROXY`、`nft`、`ipset`、`raw`、`CONNMARK`、`-m comment/owner/socket/conntrack`；
2. **`mark == 0` 保护**：绝不覆写原厂已打标流量（尤其是 `0xfe prohibit` 及 `0xa`/`0xb`）；绝不触碰原厂 `nat_for_if`/`FULLCONENAT` 与 `br0:16363`（`uuplugin`）；
3. `zteplus` 周期低频对账，仅撤销与维护本程序创建的确切链和规则；发现保留区未知占用时立即停止接管告警，绝不清他方规则；
4. **双栈诚实边界**：Phase 1 默认保持原厂 IPv6 直连（界面明确标注“仅 IPv4 透明代理”），代理 DNS 层对需代理域名提供可选 AAAA 过滤（注明无法覆盖已有缓存或字面 IPv6 地址），绝不默认切断全屋 IPv6。

---

### 4.3 真机数据面与核心选型基准结论

在巡天 BE5100（`V1.0.0.4B8.8000`）零闪存写入 tmpfs 环境下完成的核心实测指标，作为 v1.0.0 默认参数的工程依据：

| 验证维度 | 实测结果 | 架构决策 |
|---|---|---|
| **原厂 `ip_forward=0` 下数据面路径** | TCP `REDIRECT` 实测 **197–248 Mbps** 原生可用；`br0 → tun0` 外部 UDP 在 `ip_forward=0` 下被内核阻断（0/20） | 默认 `hybrid` 保持 `ip_forward=0`，TCP 走 `REDIRECT`、QUIC `UDP/443 REJECT` 回落 TCP；`tun_only` 作为显式可选档 |
| **双口 DNS 与隔离** | 角色 1（Fake-IP）与角色 2（真 IP）同域并发 **142 次查询 0 串缓存** | 独立 `:1054` 真 IP 引擎与 `:1055`→`:1053` Fake-IP 路径解耦 |
| **故障回退与规则清理** | `iptables -D` 按序号删 `-i br0 -m mac` 返回 `EMLINK`；按 `-S` 完整 spec 清理首崩 **0.14 s / 全清 0.26 s** 且保留 `ZTEPLUS_SEC_GUARD` | 所有清理逻辑（Go 与紧急 `zteplus-watchdog-cleanup.sh`）统一按 `-S` 完整 spec 回放删除 |
| **cgroup v1 内存硬限** | `memory.limit_in_bytes` 实测生效（16 MiB 压测触发 `rc=137`） | 仅代理核心进入 128 MiB cgroup，控制面留在限额外防止 OOM 连坐 |
| **默认代理核心对比（`meow-rs` vs `mihomo-lite`）** | `meow-rs` 0.31.1（无 SQLite）：`4.85 MiB xz` / `1.85 s` 冷解压 / `12.88 MiB` RSS / `-20%` CPU / 1970 无 RTC 冷启动唯一不 panic | 锁定 `meow-rs` 0.31.1 为默认核心，`mihomo-lite-lowmem`（`8.17 MiB xz` / `27.87 MiB` RSS）保留为 `CoreDriver` 第二实现 |

---

### 4.4 控制面启动状态机、OOM 防护、自更新与内建管家

```text
[启动] 保持原厂直连 → 1970 时钟钳制 + SNTP（校时前不拉订阅、不关 TLS 校验）
         ↓
      若本次为新版本自更新启动 → 进入 35 秒只读试用窗口（写接口统一返回 HTTP 423 update_pending_readonly；
                                 30 秒内早退由 init.sh 通过 1× 硬链接 .prev 自动回退，满 35 秒自动确认）
         ↓
      启动 dnsguard（:1054/:1055）与代理核心（仅代理核心置入 cgroup 128 MiB 限额，zteplus 留在限额外防 OOM 连坐）
         ↓
      验证真实 DNS + 代理连通探活通过
         ↓
      挂载 ZTEPLUS_* 接管规则 → 探针通过后提交 LKG 配置（未确认配置掉电不自动晋升）
         ↓
      [运行中]
         ├─ 常规规则/DNS/代理链/规则集变更 → meow-rs 原地热重载（20–50 ms 无感生效）
         ├─ 第 1 次崩溃 / 探活失败 → 立即清空代理接管链恢复原厂 DNS 与直连（保留 ZTEPLUS_SEC_GUARD）→ 尝试重启
         └─ 120 秒内失败 ≥3 次     → 锁定安全模式停止重试 + 推送告警（另配独立 BusyBox zteplus-watchdog-cleanup.sh 兜底）
```

| 模块 | 核心功能 | 实现细节 |
|---|---|---|
| **底座治理与自更新** | 时钟钳制、tmpfs 解压、首崩即退、事务回滚、单层 cgroup、验签自更新 | 1970→构建时间+SNTP；`xzcat` 解压到 `64M tmpfs`；仅代理核心进 cgroup 128M；内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标 + 1× 零拷贝硬链接 `.prev` + 35 秒只读试用窗口 |
| **嵌入式离线控制台与 MCP** | 移动端/桌面端全功能管理 + AI 调试协议 | 内嵌 Preact + Vite SPA（gzip `≈ 191 KiB`，最大单 JS `≈ 69 KiB`，零外链）+ 可选 `/panel/` 预压缩直出 `zashboard`；原生 Streamable HTTP MCP（`/api/v1/mcp`，独立 Bearer 令牌、29 工具、逐工具禁用与内存审计） |
| **解耦 DNS 与 80 万级去广告（`dnsguard`）** | 39 上游自动巡检 + 80 万级零指针去广告 + 内网 Hosts | 最多 12 上游 / 256 内网 Hosts / 8192 LRU 缓存 + tmpfs 自动巡检测速；16 槽 / 17 预设 / 3 组合包，反向标签前端编码零指针存储（800k 域名约 `9.1 MiB` 堆），`bypass`/`explicit` 下仍可独立生效 |
| **本机快照与便携配置备份** | 秒级回滚与跨机迁移 | 5 槽位 / 512 KiB 本机快照（支持锁定 `baseline` 与一键热恢复）；便携导出支持留空明文 `ZTEP0` 或任意长度口令加密 `ZTEP1`（`.zteplus`，导入兼容旧 `.cspd` 扩展名） |
| **实时流量与 PCDN 预警** | 防国内宽带异常上传被限速 | 轮询 `/proc/net/dev` + `ffeinfo` + `nf_conntrack` + per-LAN-IP 计数；tmpfs 环形缓存 24h 曲线；计算实时与日累计**上下行流量比**，超过阈值即时告警并定位局域网高上传设备 |
| **防蹭网与推送通知** | 新设备上线 / 异常上传 / 断网 / 安全模式实时提醒 | 监控 `/proc/net/arp` 与 DHCP 租约维护已知 MAC 白名单；新未知 MAC 接入触发 **微信（PushPlus/ServerChan/企微）、Bark、Telegram 或自定义 Webhook** 推送 |
| **Home Assistant 桥接** | 智能家居在家检测 + 路由器状态/开关联动 | 低开销 LAN JSON/REST（独立 HA 令牌生成/轮换/停用）：实时输出在线 MAC 列表、WAN 速率、代理/去广告开关、一键 WOL |
| **UU/玩辰共存编排** | 游戏加速与代理零冲突 | 扫描原厂 `PluginInfo` 与进程状态，自动避让 `uuplugin`（14554/16363）与 `wanchen`，设备列表一键设为 `direct_clean` |
| **安全护盾与实用工具** | 暴露面收敛 + SideStore + NAS 预留底座 | `ZTEPLUS_SEC_GUARD` 仅放行 LAN 访问管理端口与 DNS（独立于代理开关）、监控 4 项静默升级开关；内建 `sidestore`（`10.7.0.1` 无线续签）、`ipv6-guard`、`wol-pro`、`netcap` 与 `.cpk` 插件管理器 |

---

### 4.5 闪存、升级回滚与内存预算（4B8 实测口径）

* **`/Plugin` 闪存（4B8 初始余量约 `22.0 MiB`，强守 `≥2.5 MiB` JFFS2 GC 红线，实际可用上限 `19.5 MiB`）**：

| 场景 | 组件明细 | 落盘总计 | 距 22.0 MiB 余量 | 备注 |
|---|---|---:|---:|---|
| **v1.0.0 标准部署（无独立 zashboard）** | `zteplus.xz` (3.24) + **`meow-rs.xz` (4.85)** + 核心 `.mrs` / 证书 / 配置 (≈0.8) | **≈ 8.9 MiB** | **≈ 13.1 MiB**（扣 GC 线后**静态净余 ≈ 10.6 MiB**） | 含全部内建管家、嵌入式 Web UI 与 MCP，余量充裕用于去广告压缩槽、本机快照与 `.cpk` 插件 |
| **v1.0.0 + 独立 `zashboard` 面板** | 标准部署 (8.9) + `zashboard` 预 gzip (2.76) | **≈ 11.7 MiB** | **≈ 10.3 MiB**（扣 GC 线后**静态净余 ≈ 7.8 MiB**） | 64M tmpfs 可同时解压双份 `meow-rs` 核心 |
| **兼容备选（`mihomo-lite-lowmem` + `zashboard`）** | `zteplus.xz` (3.24) + `mihomo-lite.xz` (8.17) + `zashboard` (2.76) + 规则/配置 (0.8) | **≈ 15.0 MiB** | **≈ 7.0 MiB**（扣 GC 线后**静态净余 ≈ 4.5 MiB**） | 保留为 `CoreDriver` 第二实现，按需切换 |

* **升级与回滚策略（解决空间硬约束）**：
  1. **控制面自更新**：采用同文件系统 **1× 零拷贝硬链接备份（`zteplus.xz.prev`）**，仅在替换窗口内短暂占用单份新包体积，新版本启动后经 35 秒只读试用窗口自动确认或回退；
  2. **代理核心更新**：`meow-rs` 解压体仅 `12.46 MiB`，可在 `64 MiB tmpfs` 先校验 SHA-256 与冒烟探活再原子替换；若使用 `mihomo-lite`（解压体 `33.25 MiB`，两份超出 `64 MiB tmpfs`），升级替换时先停并释放旧 tmpfs 二进制再解压新核；
  3. **宿主机冷备**：`ZTEPlus-Tool` 与 `tools/zteplus_setup.py` 本地留存原厂冷备，随时可一键复原。
* **运行时内存（4B8 带载实测 `MemAvailable ≈ 249 MiB`，无 Swap）**：
  * `zteplus` + `meow-rs`（`~12.9 MiB` RSS）+ `dnsguard`（80 万域名极限约 `9.1 MiB` 堆）+ tmpfs 解压体总占用严格控制在安全预算内，核心进程受 128 MiB cgroup v1 硬限隔离。

---

## 5. Phase 2 深度定制演进规划（远期，保持独立门禁）

* **Phase 2A（零刷机过渡）**：利用 4B8 原厂 `lxc-start` + `veth`/`NET_NS`/`MEMCG`/`CONFIG_TAP=y` 创建独立于 `nativeC` 的沙箱容器工作区，在不刷机前提下运行现代 Linux 工具链。
* **Phase 2B（深度定制固件）**：参考 `GaoYuCan/sr7100-openwrt`、`cnjn/zx279133_npu`、`cnjn/zte-mesh`，在满足 **① 串口 `ttyAMA0` 实通 + 二级 U-Boot TFTP 救砖实演通过、② 完整 4B8 全片 `mtd0` 备份、③ 核实本机 Foresee SPI NAND 驱动兼容** 三项硬门禁后，探索 Linux 6.12+/6.18+ ImmortalWrt/OpenWrt，解锁 `nftables`、`TPROXY`、`eBPF(dae)`、`ZRAM`、`BBR`、`内核 WireGuard` 与 **~60 MiB UBIFS**。
