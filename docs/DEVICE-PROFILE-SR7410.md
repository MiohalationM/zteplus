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
| **中断与硬件加速** | FFE 40k / conntrack 20k；`NET_RX` 偏 CPU0 | **FFE 3.6.6 `max flow=120,000` / `nf_conntrack_max=60,000`**；实测 `NET_RX` 已在 **CPU0/CPU1 双核均衡（47% / 53%）** | 第二阶段监控阈值与诊断文案需按机型实际容量自适应 |
| **外设 / 传感器** | 无 USB，无温度节点 | 带 **USB 3.0**（`usb-storage.ko`、`USBFuncCfg`/`SambaCfg`/`FTPServerCfg`）；加载 `/kmodule/cpu_ctrl.ko`（标准 `/sys/class/thermal` 未注册） | 第二阶段探索 USB 观测与高通射频/温控深度遥测 |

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

## 3. 第二阶段针对性优化规划（对接 `v1.1` 多机型能力层）

在第一阶段移植稳定后，结合 [`docs/MCP-STOCK-TUNING-DESIGN.md`](MCP-STOCK-TUNING-DESIGN.md) 的多机型运行时探测架构（`StockCapabilities`），对 BE7200 Pro+ 这类 **1 GiB RAM + 42 MiB `/Plugin` + 双 2.5G + 高通 Wi-Fi 7 + USB 3.0** 高配机型做针对性释放与优化：

1. **硬件规格自适应预算（不再按 BE5100 512 MiB 一刀切）**：
   - 启动时按 `/proc/meminfo`（`MemTotal`）与 `/proc/sys/net/netfilter/nf_conntrack_max`、`/proc/zte/sys/ffe/ffeinfo` 动态识别资源档位：1 GiB 机型默认可将 `meow-rs` `memory_limit_mb` 放宽至 `256 MiB`（`server.go` 同步返回实时配置上限，不再硬编码 `128`）、Go `GOMEMLIMIT` 与 `.cpk` 插件内存上限相应放宽；
   - 健康检查与监控阈值自动对齐 `60k conntrack` / `120k FFE`。
2. **高通 QCN6224 Wi-Fi 7 与 MLO 深度适配**：
   - 将当前 `apstats` 采集抽象为统一 `WiFiBackend` 接口（`MediaTekBackend` / `QualcommBackend`），补齐 `wlanconfig` 组合 RSSI、频宽（20/40/80/160 MHz）、Wi-Fi 7 EHT/MLO（`mld0`/`mld1`）模式识别，并接入 `v1.1` 高权限 MCP 射频只读遥测与受控信道/功率调优。
3. **双 2.5G + 多网口与双 WAN 观测**：
   - 适配 `eth0`–`eth4` 物理口链路速率（`2500M` / `1000M`）与双 WAN 场景展示。
4. **USB 3.0 与固件版本跟进（`V1.0.0.8B4.8000`）**：
   - 评估只读 USB 存储/Samba 状态观测；后续在合适时机对 `V1.0.0.8B4.8000`（`2026-12-11` 发布，新增玩辰打印/花生壳插件）补做 `7B4` vs `8B4` 差分与 `StockPluginIDs` 保护清单校准。
