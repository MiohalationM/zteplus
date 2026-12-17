# ZTEPlus 插件平台与能力模块设计方案（已批准定稿 · 4B8+ 专用）

> **文档状态**：定稿生效（聚焦 `V1.0.0.4B8.8000+`，开源 GPL-3.0，放弃 `3B7` 旧代兼容；配套总体架构见 [`docs/ARCHITECTURE-DESIGN.md`](ARCHITECTURE-DESIGN.md)）。
> **核心策略**：**近期把 100% 精力聚焦在「全屋代理 + 全屋去广告 + 5 大日常管家」上**，用零额外闪存的内建微模块 + 单一真机 PK 胜出的代理核心把日常体验做到极致；同时用标准化 `.cpk` 插件契约**为未来添置 NAS 完整预留远程回家/穿透/反代扩展位**，今天不预装不占资源，以后一键加装。

---

## 1. 需求到模块的精准映射

| 核心需求 | 对应模块 / 插件 | 落地阶段 | 额外 `/Plugin` 占用 | 说明 |
|---|---|---|---:|---|
| 手机/电脑全屋无感自动分流 + 电视/Apple TV/PS5/Switch 全兼容 | **`CoreDriver`（默认 `meow-rs` 0.31.1，`mihomo-lite` 备选）** + 混合透明代理 | **v0.2–v1.0** | **4.85 MiB**（`mihomo` 8.17 MiB） | 保持 `ip_forward=0`：TCP `REDIRECT` + 双口 DNS `REDIRECT` + QUIC `UDP/443 REJECT`（可选 `tun` 档），支持 20–50ms 热重载、3 核心 + 16 自定义 `.mrs` 规则集与 Clash 订阅 |
| 全屋去广告（网页、App 开屏、智能电视广告） | **内建 `dnsguard` 80 万级零指针压缩引擎 + 角色 2 真 IP 解析 + 防 DoT 绕过** | **v0.2–v1.0** | **按需（压缩上限 8 MiB）** | 16 槽位 / 17 预设 / 3 一键组合包、零 SQLite 磨损与零 GC 指针、支持独立于代理在 `bypass`/`explicit` 生效、1–1440 分钟暂停 |
| 指定设备走代理、家人设备直连不受影响 | **Tier-0 `device-policy`（基础分流进 v0.2，可视化页在 v0.3）** | **v0.2–v0.3** | **0 MiB** | 基于 `-m mac` 实现 4 种设备角色（智能分流/仅去广告真 IP 直连/纯净直连/全局代理），无需 `ipset` |
| 与路由器自带 UU / 玩辰游戏加速和平共存 | **Tier-0 `vendor-orch`** + `device-policy` | **v0.3** | **0 MiB** | 自动识别 `uuplugin`(14554/16363) 与 `wanchen`，游戏主机标为“UU 共存直连”，永不抢流冲突 |
| 手机打开网页看网速、一键切节点/开关直连 | **双层移动 Web UI**（自研 `<100KB` 首页 + `zashboard`） | **v0.2** | **2.76 MiB** | 仅监听 `192.168.5.1:9099`，同源免密反代，手机 Safari/Chrome 流畅可用 |
| 实时流量监控 + 防异常上传（PCDN 限速预警） | **Tier-0 `net-monitor`** | **v0.3** | **0 MiB** | 借鉴 `ZTE-Stat_Max`，tmpfs 24h 曲线 + **上下行比异常告警** + 定位局域网高上传元凶设备 |
| 防蹭网 / 新设备上线推送通知 | **Tier-0 `notify-center`** | **v0.3** | **0 MiB** | 新陌生 MAC 接入/PCDN 异常/安全模式自动推送到微信（PushPlus/ServerChan/企微）、Bark、Telegram、Webhook |
| 接入 Home Assistant（在家状态检测 + 联动开关） | **Tier-0 `home-ha-bridge`** | **v0.3** | **0 MiB** | 暴露标准 LAN JSON/REST（可选轻量 MQTT Discovery）：在线 MAC 追踪、实时速率、代理/去广告总开关、WOL |
| 暴露面加固与双核性能调优（隐形保镖） | **Tier-0 `sec-guard` + `sys-tune`** | **v0.2** | **0 MiB** | 封堵 Guest/WAN 访问 `8085/8086`、监控 4 项静默升级开关、代理绑 CPU1、调优 conntrack/socket 缓冲 |
| **未来添置 NAS 时的远程能力（当前预留、暂不装）** | **Tier-2 NAS 扩展包** + 内置 `ipv6-guard`/`wol-pro` | **v0.4 预留** | **0 MiB（启用时按实际余量分配）** | 保留 `.cpk` 插件槽位，待核心定案与升级路径验证后再释放净空间加装 WireGuard / IPv6→IPv4 转发 / HTTPS 反代 |

---

## 2. 分层插件体系与 `.cpk` 规范（面向 v0.4 扩展与未来 NAS）

### 2.1 三层结构（简洁无冗余）

1. **Tier-0 · 内建零空间微模块**（编译在 `zteplus` 单静态 Go 二进制内 + 复用 4B8 ROM `BusyBox 1.35.0`，**0 字节额外闪存**，可在首页按开关独立启停）。
2. **Tier-1 · 代理核心槽位（单选互斥）**：通过统一 `CoreDriver` 管理；经真机对比实测默认采用 **`meow-rs` 0.31.1**（`4.85 MiB xz`），`mihomo-lite-lowmem`（`8.17 MiB xz`）保留为兼容第二实现。
3. **Tier-2 · 按需扩展插件（`.cpk` 标准包）**：采用声明式 `manifest.json` + `ui-schema.json`（前端自动渲染配置表单，插件 0 前端体积）+ `payload.xz`（`dict≤4 MiB`），由插件引擎执行五道自动门禁：
   * **架构/固件门禁**：强制 `4B8+`、`aarch64-static`（检查 `PT_INTERP=None`）与内核特性检查；
   * **空间门禁**：安装后 `/Plugin` 剩余必须 **`≥2.5 MiB`**（JFFS2 GC 保护红线）；
   * **内存门禁**：已启用插件预估 RSS 总和不得超过安全阈值（默认 **32 MiB**，可调上限 **64 MiB**），统一受 `cgroup v1` 内存限额保护；
   * **冲突门禁**：校验端口/路由/槽位互斥及与原厂 `uu`/`wanchen`/`dnsmasq` 的避让关系；
   * **完整性与发布门禁**：内部安装校验 **SHA-256** 与解压上限，公开社区发行前补齐发布包签名验证与 GPL 源码/第三方声明，卸载时逐项清理规则与文件，保证零残留。

---

## 3. 全屋去广告专项设计（`dnsguard` 80 万级紧凑引擎）

针对家庭网络常见的 **网页 + 手机 App 开屏 + 智能电视/盒子广告与设备遥测**，避免照搬吃内存又伤 NAND 闪存的 AdGuard Home，ZTEPlus 在控制面内建 `dnsguard` 三层轻量协同引擎：

1. **80 万级零指针压缩引擎替代巨型文本/SQLite**：
   * 支持 **16 个规则槽位**（`adblock`..`adblock16`）、**17 套实测内置预设**（国内主力、全球综合、隐私/防钓鱼、小米/华为/Windows/Apple 设备遥测）与 **3 套一键组合包**（`minimal` 极简零误杀 / `balanced` 均衡推荐主力 / `strong` 强效高拦截 + 防钓鱼），同时支持自定义公网 HTTPS 订阅或本地导入；
   * 核心采用反向标签前端编码（front-coded）**零指针紧凑存储（`CompactSet`）**，支持最高 **800,000 条去重域名**（800k 满载常驻堆仅约 **9.1 MiB**、约 `12.2 B/域名`、零 GC 指针扫描开销、零中断原子重载），单列表下载上限 `8 MiB`，`/Plugin` 压缩闪存总预算 `8 MiB`（每槽独立 gzip 落盘，不常驻原始文本），支持全局定时自动刷新（1–168 小时）、一键撤销回退（`undo`）与域名命中反查（`lookup`）。
2. **分角色真 IP 解析、代理独立解耦与防绕过机制**：
   * LAN `UDP/TCP 53` 经 `ZTEPLUS_DNS_REDIR` 按设备角色严格分流：`smart`/`global` 走 `:1055`（广告过滤 + 内网 Hosts → 核心 `:1053` Fake-IP）；**`adblock_only`（仅去广告直连）走独立 `:1054`（过滤广告后返回真实 A/AAAA，绝不发 Fake-IP `198.18.0.0/16`）**；`direct_clean` 走原厂 DNS；
   * **与代理核心彻底解耦**：即使代理处于 `bypass`（原厂直连）或 `explicit`（手动端口）模式，只要启用去广告、DNS 优选或内网 Hosts，数据面仍会仅挂接 `ZTEPLUS_DNS_REDIR` 将局域网 DNS 引至 `:1054` 生效，无需开启代理核心；
   * 提供「**防广告绕过加强（`anti_dot`）**」开关：可选阻断局域网发往公网的 `DoT (TCP/853)`（并提示严格加密 DNS 客户端未必自动回退，同域视频贴片广告无法仅靠域名区分）。
3. **家庭友好防误杀体验**：
   * 控制台提供 **一键临时暂停**（常用 5 / 15 / 60 分钟，API 支持 `1..1440` 分钟，到点自动恢复）与独立总开关（`enable` / `disable`）；
   * 支持从 500 条内存环形 DNS 查询日志一键把误杀域名加入白名单，或为单台设备开启「跳过广告过滤」。

---

## 4. 代理核心真机对比实测结论

针对 **标准 Clash YAML 远程节点订阅 + VLESS/REALITY/Hysteria2/Trojan + SS/VMess + `.mrs` 规则分流/去广告 + 1970 无 RTC 冷启动** 全维度对比，两位候选核心已完成同机零闪存写入实测：

| 对比维度 | `mihomo-lite-lowmem` (`v1.19.34` · 备选) | **`meow-rs` (`0.31.1` 自编译无 SQLite · 默认胜出)** |
|---|---|---|
| **语言 / 许可** | Go / GPL-3.0 | **Rust / MIT** |
| **落盘体积 (`xz dict=4MiB`)** | 8.17 MiB（raw 33.25 MiB） | **4.85 MiB（raw 12.46 MiB，省 3.32 MiB）** |
| **ROM `xzcat` 冷解压 / 带载 RSS** | 3.40 s / 峰值 37.62 MiB / RSS 27.87 MiB | **1.85 s / 峰值 16.74 MiB / RSS 12.88 MiB（省 54%）** |
| **REDIRECT→SS 吞吐 / CPU** | 232.9 Mbps（绑核 244.5）/ 0.857 核 | **237.6 Mbps（绑核 247.8）/ 0.689 核（省 20% CPU）** |
| **1970 无 RTC 冷启动** | ❌ 100% panic（`xhttp.init` 越界） | ✅ **正常启动、API 200** |
| **协议覆盖 & `.mrs` 去广告** | ✅ 全覆盖，`.mrs` 917 条一致 | ✅ 全必需客户端协议 + `.mrs` 917 条一致 + 额外支持 `dns.response-rules`（需合规 RFC1035 上游） |
| **`zashboard` REST 面** | ✅ 100% 全量原生 | ✅ 实测 9 个核心端点与 `PUT /configs` 热重载全 200（字段有精简，由 `CoreDriver` 探测适配） |

> **说明**：`Xray-core` 因不支持 Clash 订阅与 `zashboard`，`sing-box` 因体积过大且失去 `zashboard` 支持，均不作为本次 PK 主选项（`CoreDriver` 架构仍保留未来扩展口）。

---

## 5. 未来 NAS 扩展包预留清单（v0.4 按需上架，当前 0 占用）

当后续添置 NAS 并需要从外网安全回家访问时，依托家庭宽带的 **公网 IPv6** + 核心定案后的 `/Plugin` 实际净余空间（默认 `meow-rs` 方案静态余量约 `8.64 MiB`，`mihomo` 方案约 `5.32 MiB`，均须留足升级替换余量），可按需加装：

| 预留插件 ID | 底层组件 | 预估 `/Plugin` (`xz`) | 配合 NAS 的典型用法 |
|---|---|---:|---|
| **`vpn-wireguard`** *(首推)* | `boringtun` / `wireguard-go` (MIT/BSD) | ~1.8 MiB | 手机 5G 通过家里公网 IPv6 直连回家，无中转限速、对无 AES-CE 的 A53 最友好，直接访问 NAS 全部服务 |
| **`net-socat-relay`** | `socat` / `realm` (MIT/GPL) | ~0.5 MiB | 公网 IPv6 端口转发到家里仅支持 IPv4 的 NAS/监控/服务 |
| **`http-gateway`** | 自研轻量 Go HTTPS 反代 + ACME 证书 | ~2.3 MiB | 开源轻量替代闭源 Lucky：给 NAS/Home Assistant/相册配独立 HTTPS 域名并自动续期证书 |
| **`vpn-easytier-mini`** / **`tunnel-frpc`** | `EasyTier` 裁剪版 / `frpc` | ~3.5–5.5 MiB | 如果未来宽带没有公网 IPv6 时的 P2P 打洞 / VPS 穿透兜底方案 |
| **`net-iperf3-diag`** / **`sys-sftp-scp`** | `iperf3` / `sftp-server` | ~0.55 MiB | 局域网 NAS 千兆/Wi-Fi 7 测速与 SFTP 管理辅助 |

> **已有免费能力提前到位**：`ipv6-guard`（IPv6 动态前缀后缀掩码放行，重拨换前缀不掉线）与 `wol-pro`（远程一键唤醒 NAS/台式机）属于 Tier-0，从 v0.3 起即随管理面零成本内建。

---

## 6. 明确不做清单（坚守 BE5100 硬件边界）

* **不做 `3B7` 旧固件适配**（聚焦 `4B8+`）；
* **不装 `AdGuard Home`**（11 MiB + 高内存 + SQLite 磨损 NAND，由内建 `dnsguard` 80 万级零指针压缩去广告引擎替代）；
* **不装闭源 `Lucky` / 超大 `cloudflared` / `sing-box`**；
* **不做 Samba / 下载机（Aria2/Transmission）/ 网盘 / Docker**（BE5100 无物理 USB 口、无 `SECCOMP`、仅 128 MiB NAND，此类重负载存储与容器服务应交由独立 NAS 承担）；
* **Phase 1 不做 `dae`（eBPF）、`ZRAM`、`BBR`、`内核 WireGuard` 及任何强依赖 `ipset`/`nftables`/`TPROXY`/`conntrack` 的方案**（原厂 5.4.196 内核已裁除上述模块，强插未签名 `.ko` 存在高风险；此类深度特性统一留待 **Phase 2B Linux 6.12+/6.18+ OpenWrt** 定制固件原生支持）。
