# 中兴问天 BE7200 Pro+（ZXSLC SR7410）硬件与系统档案

> **采集对象**：`192.168.5.1`，ZTE ZXSLC SR7410 / 问天 BE7200 Pro+  
> **实测固件**：`V1.0.0.7B4.8000`（BootVer `V1.1.1`，HardwareVer `V1.0.0`，CSP `V4.0.00`，内核构建 `2026-02-28`）  
> **脱敏说明**：仅记录公开硬件/内核/系统架构信息，全部 MAC、设备 SN、SSID、管理密码、私钥与网络凭据均已剔除；原始离线记录与固件镜像保存在 `.gitignore` 排除的 `work/sr7410/` 本地目录中。

---

## 0. 快速结论（对比 BE5100 / SR7100 4B8）

| 维度 | 巡天 BE5100（SR7100 `4B8.8000`） | 问天 BE7200 Pro+（SR7410 `7B4.8000`） | 适配影响 |
|---|---|---|---|
| **SoC / CPU** | ZTE `ZX279133`（2×A53 @ 1 GHz，无 ARMv8 CE，仅 NEON+CRC32） | **同款 `ZX279133`**（2×A53 @ 1 GHz，无 ARMv8 CE，仅 NEON+CRC32） | 静态 `aarch64` Go 控制面与 `meow-rs` 二进制 **100% 共用** |
| **内核 / 防火墙** | Linux `5.4.196` aarch64，`iptables/ip6tables v1.4.13` | **同代 Linux `5.4.196` aarch64，`iptables/ip6tables v1.4.13`** | 数据面规则、`/dev/net/tun`、`TPROXY`/`REDIRECT`/`FULLCONENAT` 与 `ip rule pref 100 / table 1000 / fwmark 0x100000` 完全一致 |
| **内存** | 512 MiB Winbond（`MemTotal ~413 MiB`） | **1024 MiB Winbond**（`MemTotal ~663 MiB`，空载 `MemAvailable ~398 MiB`，满载 ZTEPlus + `meow-rs` 后仍余 **`~364 MiB`**） | 第二阶段可按 `MemTotal` 自适应放宽核心内存上限（如 `128 → 256 MiB`）与插件内存预算 |
| **NAND / `/Plugin`** | 128 MiB Foresee SPI-NAND，`/Plugin` 30 MiB | **256 MiB Foresee SPI-NAND**（19 个 MTD 全 **0 坏块**），`/Plugin` **42 MiB**（安装 Dropbear + ZTEPlus + `meow-rs` 后仍余 **`30.5 MiB`**） | 远高于 `2.5 MiB` JFFS2 GC 底线，可容纳更多规则集与 `.cpk` 插件 |
| **32 位用户态与共享库** | ELF32 ARM，`/lib/ld-linux.so.3` + **`/kmodule/lib`** | ELF32 ARM，`/lib/ld-linux.so.3` + **`/lib`**（**无 `/kmodule/lib` 目录**） | Dropbear 需改为 `--library-path /kmodule/lib:/lib`（已适配，双机零冗余共用） |
| **BusyBox / LXC / 自启** | `/lxc/lxclower/bin/busybox` v1.35.0，`nativeC` + `pluginmgr` + `PluginInfo(StartMode=1)` | **完全一致**（已实测冷启 `+74s` 由 `pluginmgr` 在宿主 mnt ns + 根 cgroup `/` 自动拉起 SSH，无需劫持 `dlspeed_rt.tar.gz`） | Tier 1 & Tier 2 沿用零侵入 `PluginInfo` 机制 |
| **有线网口** | 3×千兆（`eth0` WAN + `eth1`–`eth2` LAN） | **双 2.5G（`eth0`/`eth1`）+ 三千兆（`eth2`–`eth4`）**；DHCP/IPoE WAN 使用 **`nbif0`** | `linkstats` 扩展至 `eth1`–`eth8`；`netmon` 新增 `nbif*` WAN 回退；`ParseARP` 过滤 `nbif*`/`eth0` 防上级网关混入设备表 |
| **Wi-Fi 方案** | MediaTek **MT7992**（`iw dev <iface> station dump`） | 双高通 **QCN6224**（`qca_ol`/`wifi_3_0`/`umac`，支持 MLO `phy#0` + 2.4G `phy#1` + 5G 160MHz `phy#2`） | `iw station dump` 返回空，改由 **`/sbin/apstats -v -i <iface> -R`**（及 `wlanconfig`）获取实时单设备字节/速率/RSSI（已实测 `2161.8~2402 Mbps` / `-54 dBm`） |
| **中断与硬件加速** | FFE 40k / conntrack 20k；`NET_RX` 偏 CPU0 | **FFE 3.6.6 `max flow=120,000` / `nf_conntrack_max=60,000`**；高负载下实测 `NET_RX` 约 **91–95% 落在 CPU0** | 监控阈值自动对齐 60k/120k；继续将 `meow-rs` 绑核 CPU1 可避开 CPU0 软中断竞争 |
| **外设 / 传感器** | 无 USB，无温度节点 | 带 **USB 3.10 xHCI**（控制器标称 10 Gbps SSP，`USBFuncCfg`/`SambaCfg`/`FTPServerCfg`）；**3 路硬件温度传感器**（SoC `/proc/tempsensor` 52–53°C、`thermaltool -i wifi0/wifi1` 53°C/57–58°C） | 已接入系统页 USB 只读状态；3 路温度节点可供 `v1.1` `stock_hardware_perf` 直接采集 |

---

## 1. 硬件与内核详情

### 1.1 SoC、CPU 与加密指令
- **BoardType**：`SR7410`（`/proc/capability/boardtype`：`cpuname: ZX279133`，`cpuprocess: 2`，`cpufrequen: 1000MHZ`，`totalram: 1024M`，`rammanu: Winbond`，`flashsize: 256M`）
- **CPU**：2 × ARM Cortex-A53 r0p4，`Features: fp asimd evtstrm crc32 cpuid`（**无 ARMv8 AES/SHA/PMULL 硬件扩展**，`/proc/crypto` 为 `aes-arm64`、`sha256-arm64-neon`、`ghash-neon`）。
- **用户态 ABI**：32 位 ARM EABI（`ELF32`, machine `0x28`），`/lib/ld-linux.so.3 -> /lib/ld-2.26.so`；同时内核为 `aarch64`，可原生运行静态编译的 64 位 `aarch64` ELF。
- **UID 0 账号**：`Z500_w9bZ`（`uid=0 gid=0`，home `/root`，shell `/bin/sh`）。
- **同底包机型提示**：`/etc/init.norm` 同时分支处理 `SR7410`（问天 BE7200 Pro+）与 `SR7420`（问天 BE7200 MAX）。

### 1.2 闪存与 MTD 分区布局（256 MiB Foresee SPI-NAND）
- 擦除块 `128 KiB`（`0x20000`），页 `2 KiB`，OOB `128 B`；全片 `mtd0`–`mtd18` 实测 `bad_blocks=0`。
- A/B 双槽：`mtd6`（`kernel1`, `80 MiB`, `0x00800000`）与 `mtd7`（`kernel2`, `80 MiB`, `0x05800000`），`mtd8`（`rootfs1`, `56.25 MiB`, `jffs2 ro`）。
- 可写持久化分区：`mtd18`（`Plugin`, `42 MiB` / `43,008 KiB`），挂载于 `/Plugin`（`/apps -> /Plugin`），初始剩余 `~39.4 MiB`。
- 内存 `tmpfs`：`/var` `85 MiB`、`/tmp` `20 MiB`、`/plugintmp` `39 MiB`、`/DPITMP` `60 MiB`。

### 1.3 网络、无线与配置表
- **以太网**：`eth0`（2500M，WAN 逻辑口 0）、`eth1`（2500M）、`eth2`/`eth3`/`eth4`（1000M），驱动 `rlt8226b.ko` + `rtl8373_switch.ko`；DHCP/IPoE WAN 逻辑接口为 `nbif0`。
- **Wi-Fi 7**：双高通 `QCN6224`（PCIe `17cb:1109`），`phy#0` MLD（`mld0`/`mld1`）、`phy#1` 2.4G（`wlan0`–`wlan3`）、`phy#2` 5G 160 MHz（`wlan4`–`wlan7`）。
- **Wi-Fi 工具**：`/sbin/iw`、`/sbin/wlanconfig`、`/sbin/apstats`、`/sbin/cfg80211tool`、`/sbin/wifitool`、`/sbin/athstats`、`hostapd_cli`。
- **Type-4 配置容器与 CSP 表**：
  - 密钥/IV：`SR7410Key80748010` / `SR7410Iv80748010`，分块 `65,536 B`，实测解码/重编码字节级一致（`byte_identical=true`）。
  - `TelnetCfg`、`PortControl[ServName=TELNET]`、`DHCPSHostInfo`、`AccessDev`、`PluginInfo`、`LXCInfo` 及 4 项静默升级开关（`CloudServer.AutoUpgrade` / `ScheduledUpgrade`、`TimeUpgrade.TimerSwitch`、`Upgrade.UpgradeUserCfgEn`）与 BE5100 `4B8` 字段一致。

---

## 2. 第一阶段移植实机验证记录（`V1.0.0.7B4.8000`）

- **Tier 1（`ZTEPlus-Tool`）**：
  - 自动识别 `profile_id: sr7410`；
  - 原厂 `config.bin` 冷备 + Type-4 往返校验通过；
  - 一键部署内置 Dropbear 2026.94（`/kmodule/lib:/lib`）、注册 `PluginInfo` 行 0（`ssh32`）、锁定 4 项静默升级开关、即时关闭明文 Telnet `:23`；
  - **实机冷重启验证通过**：约 `+74s` 由原厂 `pluginmgr` 在宿主机根挂载命名空间与根 cgroup (`/`) 自动拉起 Dropbear SSH，`:23` 保持关闭。
- **Tier 2（`ZTEPlus` 完整套件 — 全链路实机验收通过）**：
  - `zteplus-tool --cli install` 预检、上传（13 文件）、原地保留配置重装（`config_preserved=true`）均 0 错误通过，安装后 `/Plugin` 剩余 **`30.5–30.6 MiB`**；
  - `zteplus`（RSS `~17 MiB`）+ `meow-rs v0.31.1`（RSS `~11.5–15 MiB`，已加入 `/sys/fs/cgroup/memory/zteplus-core`）+ `:1055` DNS + `ZTEPLUS_SEC_GUARD` + 透明分流规则全部就绪，`alerts=[]`；
  - 通过高通 `apstats -v -i wlan4 -R` 回退成功采集 Wi-Fi 7 客户端信号（`-54 dBm`）、协商速率（`2161.8~2402 Mbps`）与实时流量；`ParseARP` 过滤 `nbif0` 后局域网设备列表纯净无上级网关混入；
  - `tools/health_check.py --live` 实测 `PASS=6 WARN=2 FAIL=0 INFO=1`（零写入 `/Plugin`）；
  - **实机冷重启验证通过**：冷启约 `+90s` 由原厂 `pluginmgr` 在宿主机根挂载命名空间（`mnt:[4026531840]`）自动拉起 `:9099` 控制台与 `meow-rs` 核心（`core_running=true`，`dns_smart/dns_real=true`，`:23` 保持关闭，可用内存 `~349 MiB`）；
  - **实机标准卸载还原验证通过**：`zteplus-tool --cli restore --tier standard` 执行 28 步，清理 9 条防火墙链、`ZTEPLUS_*` 残留计数 `0`、`/Plugin` 空间恢复至 `39.1 MiB`、`PluginInfo` 行 0（`ssh32`）完好、原厂 Wi-Fi 与外网直连 `HTTP 200` 无断网，随后复装 `:9099` 正常上线。

---

## 3. 第二阶段多机型能力层与硬件自适应（已落地）

在第一阶段移植稳定后，已落地 **三层多机型统一架构**（完整复盘见 [`docs/CASE-STUDY-SR7410.md`](CASE-STUDY-SR7410.md)），对 BE7200 Pro+ 这类 **1 GiB RAM + 42 MiB `/Plugin` + 双 2.5G + 高通 Wi-Fi 7 + USB 3.0** 高配机型实现零分叉运行期自动适配：

1. **硬件规格自适应预算（`internal/hwprofile`，不再按 BE5100 512 MiB 一刀切）**：
   - 启动时读取 `/proc/capability/boardtype`（`totalram`）、`/proc/meminfo`、`/proc/sys/net/netfilter/nf_conntrack_max`、`/proc/zte/sys/ffe/ffeinfo`、`/proc/capability/ethernetmac` 与 `/proc/capability/portinfo`，自动分档为 `standard`（512M）/ `pro`（1G）/ `ultra`（2G+）；
   - BE7200 Pro+ 自动识别为 **`pro` 档**（经真机满载压测标定）：`meow-rs` cgroup 上限释放至 **`256 MiB`**、Go `GOMEMLIMIT` 调整为 **`128 MiB`**、`.cpk` 插件池放宽至 **`96 MiB`**、去广告规则上限放宽至 **`150 万条` / `14 MiB` 闪存预算**、DNS 缓存上限放宽至 **`24,576` 条 / `12 MiB`**、本机快照放宽至 **`10` 份 / `2 MiB`**；`/api/v1/system/info` 同步返回实时 `hardware` 能力快照与实际生效 `limits`；
   - `ZTEPlus-Tool` 新装配置将 `core.memory_limit_mb` 设为 `0`（自动档位，兼容旧版控制面安全回落 `128 MiB`）。
2. **统一无线驱动抽象（`internal/wifi`）**：
   - 抽象 `wifi.Driver` 接口（`MediaTek` `iw` / `Qualcomm` `apstats`+`wlanconfig` / `Auto`），合并高通 `wlanconfig` 准确组合 RSSI（如 `-49 dBm`）与 `IEEE80211_MODE_*` 模式识别（`Wi-Fi 7 · 160MHz`），并汇总 2.4G / 5G / MLO 射频摘要展示于设备详情与系统页。
3. **能力驱动 Web UI 与 `.cpk` 硬件门禁**：
   - 系统页新增「硬件能力」卡片，动态展示资源档位、Conntrack/FFE 容量、`eth0`–`eth4`（双 2.5G + 三 1G）实时连接状态与射频摘要；**USB 3.0 信息仅在检测到 USB 控制器时按需显示**（BE5100 自动隐藏）；
   - `.cpk` 插件清单与 `tools/cpk_pack.py` 新增可选 `min_ram_mb` 与 `requires_capabilities`（如 `usb`、`pro_ram`、`25g`、`mlo`）安装门禁，让高配/外设功能以插件按需分发、保持核心包轻量。
4. **后续跟进**：
   - 下一阶段将推进 [`docs/MCP-STOCK-TUNING-DESIGN.md`](MCP-STOCK-TUNING-DESIGN.md)（`v1.1` 高权限 MCP 原厂底层联合调优与工具箱兜底恢复）；并在合适时机补做 `V1.0.0.8B4.8000` 固件差分与 `StockPluginIDs` 校准。

---

## 4. 硬件摸底与极限性能压测实测数据（`V1.0.0.7B4.8000`）

> 以下数据均在真机 `192.168.5.1`（与 MacBook Wi-Fi 7 160 MHz 互联）上通过纯内存 `tmpfs` 基准程序实测获得，全程 `/Plugin` 零写入、零重启、`failcnt=0`、`overflow_cnt=0`。

### 4.1 硬件规格深挖（只读）
- **工艺与频率**：`ZX279133` 为 **TSMC 22nm ULP**（`zx_pvt_sensor_cln22ulp`），2×A53 锁定 **`1,000 MHz`**（`opp_table0` 含 500–1300 MHz 但未启用 cpufreq）；无 ARMv8 AES/SHA 硬件加密扩展。
- **三路真实温度传感器**：SoC 芯片结温 `/proc/tempsensor`（空闲 `52 °C` / 双核满载 `53 °C`，`865–867 mV`）；2.4G QCN6224 `thermaltool -i wifi0 -get`（`53 °C`）；5G QCN6224 `thermaltool -i wifi1 -get`（`57–58 °C`），射频温控降频阈值 `105 °C`，全程 **0% 热降频**。
- **PCIe 与双 QCN6224 4×4**：两颗高通 `QCN6224`（`17cb:1109`）各自挂载独立 **PCIe Gen3 ×1（7.88 Gbps）**；5G `4×4 MIMO / 160 MHz / 4096-QAM`（5,765 Mbps PHY，29 dBm）+ 2.4G `4×4 MIMO / 40 MHz / 4096-QAM`（1,376 Mbps PHY，30 dBm）= `7,141 Mbps`（BE7200）。
- **USB 与内存 / 闪存实测**：USB 控制器 `15010000.usb3` 暴露 **USB 3.10 SuperSpeedPlus（10 Gbps）** 根集线器；1,024 MiB 物理 DRAM 中 `361.1 MiB` 由 QCN6224+NPU 启动预留，Linux `MemTotal = 663.4 MiB`、可用余量 **`~355 MiB`**；Foresee 256 MiB SPI-NAND 顺序只读速度仅 **`1.44–1.84 MiB/s`**（再次验证运行期全驻留 `tmpfs` 的必要性）。

### 4.2 算力、加解密与网络极限压测
| 压测维度 | 实测结果 | 关键瓶颈与工程结论 |
|---|---|---|
| **内存拷贝带宽** | L1D `4.03 GiB/s` · L2 `3.13 GiB/s` · 主内存 `1.48–1.51 GiB/s`（~3.1 GB/s 读写） | 单核即可吃满 ~98% 主存带宽 |
| **加解密（TLS 回环，CPU1 单核 vs 双核）** | `AES-128-GCM` **`17.2 Mbps`** (1T) / `33.7 Mbps` (2T)；**`ChaCha20-Poly1305`** **`301.9 Mbps`** (1T) / **`599.0 Mbps`** (2T) | **ChaCha20 比 AES-GCM 快 17.5 倍！** 无 AES CE 机型节点务必优先选 ChaCha20-Poly1305 / TLS 1.3 自动协商 |
| **Wi-Fi 7 ↔ 路由器本机慢路径 TCP** | 下行 `134–137 Mbps`，上行 **`165–186 Mbps`**（0 丢包 / <0.02% 重传） | 5G Wi-Fi MSI 中断 `pci1_wlan_grp_dp_4` 与 95.9% `NET_RX` 全部绑定 **CPU0**（`rps_cpus=0`），无线本机慢路径上限 ~180 Mbps（普通 WAN↔LAN 直连走 FFE/NPU 硬件加速可达多千兆） |
| **`meow-rs` `:7890` 代理压测（CPU1）** | 双程无线折返 4 并发 **`81.32 Mbps`**（~`162.6 Mbps` 线速），100 并发小包 **`831.1 QPS`**，0 错误，cgroup 峰值 `13.31 MiB / 256 MiB` | 瓶颈仍在 CPU0 Wi-Fi 软中断（66.6%），CPU1 上 `meow-rs` 仅占用 **18.9%**；有线 LAN→WAN + ChaCha20 代理预计可达 `250–300 Mbps` |
| **DNS 引擎极限压测（32 并发）** | `:1054` 缓存命中 **`3,859.4 QPS`**（P50 `8.06 ms` / P99 `14.58 ms`）；`:1055` Fake-IP **`1,386.9 QPS`**（P50 `21.8 ms` / P99 `42.6 ms`） | 零丢包、FD `20 → 20` 零泄漏，轻松支撑百台级终端并发 |
| **控制台 HTTP API（20 并发）** | `/api/v1/auth/state` **`1,049.8 QPS`**；`/api/v1/ha/state` **`401.9 QPS`** | 0 错误，RSS 波动 ~1.1 MiB 后回落，零泄漏 |
| **真机满载压测 — 去广告 + DNS 缓存叠加** | 80 万 / 120 万 / 160 万去广告查表稳定 **`5.1–5.7 µs`**；`24,576` 满载 DNS 缓存实占 `13.9–18.8 MiB` `RssAnon`（125k 指针对象，GC Mark `65–75 ms`，故不继续上调）；`160 万` 热重载在 `GOMEMLIMIT=96 MiB` 下触发 14× p99 抖动（`4.86 ms`），调至 **`128 MiB`** 后回归 `345 µs`（并顺手修复 `fcBuilder.finish()` 预分配触发的三倍缓冲拷贝） | 实测标定 Pro 档为 `GoMemoryLimit=128 MiB`、`Adblock 150 万条 / 14 MiB`、`DNS 缓存 24,576 / 12 MiB` |
| **真机满载压测 — `meow-rs` 规则/节点与真加密分流** | **134 万条真实 `.mrs` + 2,000 节点 + 4 代理链**冷启 `17.5 s` / 热重载 `17.0 s` / 峰值仅 **`62.7 MiB`**（140 万纯 `text` 峰值 `138–178 MiB`，128 MiB 会 OOM、256 MiB 从容扛住）；真实 Trojan 加密代理 CPU1 单核上限：**ChaCha20-Poly1305 `~380–430 Mbps`**（TLS 1.3 自动协商）vs **AES-128-GCM `~190–225 Mbps`**；23.5 万 `.mrs` 全量规则匹配耗时 **`< 0.1 ms`** | 实测验证 `CoreMemoryLimit=256 MiB` 恰到好处；`.mrs` 二进制规则比纯文本快 `4.6×` 且省 `2.5×` 内存 |
