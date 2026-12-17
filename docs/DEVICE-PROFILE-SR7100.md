# 中兴巡天 BE5100（ZXSLC SR7100）硬件与系统档案

> **版本说明（2026-12-12）**：本文 §1–§9 是 `V1.0.0.3B7.8000` 的全量基线，原始数据保留不改；设备已升级到 `V1.0.0.4B8.8000` 并完成带载只读复测，4B8 实机差分摘要见 §10。

> **采集对象**：`192.168.5.1:22`，ZTE ZXSLC SR7100 / 巡天 BE5100  
> **采集方式**：仅通过 key-only SSH 执行只读命令；未创建/修改/删除任何路由器文件，未执行 `sendcmd DB set/save`，未重启。  
> **采集时间**：2026-12-12（主机时间）；设备无 RTC/NTP，`date` 显示 1970-01-01，`/proc/uptime` 约 1567 s。  
> **原始脱敏记录**：`work/device-profile-raw.txt`（本地离线留存，已 gitignore）  
> **原始文件 SHA256**：`F1C525697B886BED44F465A235760396CDADAA19B6C8FFB8A0310E75730E6533`  
> **脱敏约定**：`<MAC>`、`<ADMIN-USER>`、`<SSID-2G>`、`<SSID-5G>`、`<MESH-SSID>`、`<DEFAULT-5G-SSID>`、`<UPGRADE-KEY>`。私网 `192.168.5.0/24` 保留；未发现公网 IP、明文口令、Wi-Fi PSK、SN/LOID/PIN 或私钥内容。

---

## 0. 快速结论（TL;DR）

| # | 结论 | 置信度 |
|---|---|---|
| 1 | SoC 为 **ZTE ZX279133**，双核 **ARM Cortex-A53 r0p4**，**固定 1.0 GHz**；DT 有 500 MHz–1.3 GHz 的 OPP 表，但没有 `cpufreq`/`cpuidle`/`thermal`/`hwmon` 注册。 | 实测 |
| 2 | **硬件不具备 ARMv8 Crypto Extensions（AES/PMULL/SHA1/SHA2），仅具备 NEON（`asimd`）与 `crc32`。** 内核虽编入了 `*_ce` 符号（`kallsyms` 可见），但启动探测硬件后 **0 个 `*-ce` 驱动注册**，`/proc/crypto` 实际落回标量/NEON 实现（`aes-arm64`、`sha256-arm64-neon`、`ghash-neon`、`sha1-generic`）；`/proc/cpuinfo` 与 32 位 `AT_HWCAP2=0x10`（仅 `CRC32`）完全一致。 | 实测 + 交叉验证 |
| 3 | **当前固件下 3 个 RJ45 均按千兆配置（无已验证可用 2.5G 口）。** `boardtype=SR7100`，UNI0=WAN（`eth0`），UNI1/2=LAN（`eth1/eth2`），CSP 三口均报告 1000Mbps。`dmesg` 中虽可见 RTL8226B 物理探测并初始化成功，但启动日志同时出现 `2500BASE-X com pll lock failed`，且 LAN 2.5G 未接 2.5G 对端实测验证，按 3×1000M 处理。 | 实测 + 交叉验证 |
| 4 | Wi-Fi 为 **MediaTek MT7992**，PCIe **Gen3 x2（8 GT/s ×2）**，双频 Wi-Fi 7（EHT）；**5G 3T3R / 160 MHz，2.4G 2T2R / 40 MHz**；EHT MCS 0–11（5G 160 MHz 下 MCS 8–11 未宣告）。 | 实测 |
| 5 | NAND 为 **Foresee SPI NAND 128 MiB**（2 KiB page / 64 B OOB / 128 KiB erase），**所有 MTD 分区坏块计数为 0**；但 JFFS2 启动日志有 1 处数据 CRC 错误，且无 `ecc_stats` 可查。 | 实测 |
| 6 | SoC 有 PVT 温度传感器（`zx_pvt_sensor_cln22ulp`），但 **没有 sysfs/hwmon 温度节点**；无风扇。启动日志仅有原始值 `0x1a1`，无法换算为可靠摄氏度。 | 实测 |
| 7 | IPv6 防火墙能力与 IPv4 基本对等：`nat/mangle/filter` 三表、`REDIRECT/MARK/CONNMARK/DNAT/SNAT/MASQUERADE/NETMAP`、`mac/physdev/appid/urlfilter6/psd6` 均可用；`nat66_post` 存在但未配置规则。 | 实测 |
| 8 | 用户态是 **32 位 ARM EABI**（ELF32, machine 0x28），内核是 aarch64；glibc 2.26、BusyBox 1.17.2、iptables 1.4.13、iproute2-ss120521（2012 年）。部署新工具时：**动态链接**只能用 32 位 ARM（缺 64 位 libc）；**静态链接的 64 位 aarch64 ELF 可以原生运行**（已实机验证）。 | 实测 |
| 9 | 当前 IPv4 转发为 **0**（`ip_forward=0`），IPv6 转发为 **1**；这是 WAN 未连接时的运行态，不能据此认为设备不支持 IPv4 路由。 | 实测 |
| 10 | 安全面：`telnetd` 监听 0.0.0.0:23；`/etc` 下多把工厂私钥为 world-readable；BusyBox/OpenSSL/iptables 均较旧。 | 实测 |

---

## 1. 硬件规格总表

### 1.0 一页总表

| 维度 | 结论 |
|---|---|
| SoC | ZTE **ZX279133**（DT `ZTE 133` / `zte,133`） |
| CPU | 2 × **Cortex-A53 r0p4**，ARMv8-A，**固定 1.0 GHz**；无 cpufreq/cpuidle |
| 加密扩展 | **无 ARMv8 CE（AES/PMULL/SHA1/SHA2）**，具备 NEON（`asimd`）与 `crc32`；内核仅注册标量/NEON 回退驱动（`aes-arm64`/`sha256-arm64-neon`/`ghash-neon`），内核无 `poly1305`；用户态代理可走自带密码库（无 AES-CE 时 ChaCha20-Poly1305 常优于纯软件 AES-GCM） |
| 内存 | **512 MiB Winbond**；MemTotal 422,640 KiB；无 swap；约 100 MiB（102,096 KiB）保留给内核/加速器 |
| NAND | **Foresee SPI NAND 128 MiB**，2 KiB page / 64 B OOB / 128 KiB erase；**坏块 0**；无 ECC 统计 |
| 2.5G PHY | **RTL8226B（2.5G 能力）但本机无可用 2.5G 口**；2500BASE-X PLL 锁定失败，CSP 三口均 1000M |
| Wi-Fi 7 | **MediaTek MT7992**，PCIe Gen3 x2；5G 3T3R/160 MHz，2.4G 2T2R/40 MHz；EHT |
| 以太网 | **3 × RJ45 全千兆**：UNI0=WAN（`eth0`），UNI1/2=LAN（`eth1/eth2`） |
| PCIe | 1 × root port（ZTE `1cf2:2205`）+ 1 × MT7992（`14c3:7992`），均 Gen3 x2 |
| 温控 | PVT 传感器存在，但**无 thermal/hwmon/sysfs 温度**；无风扇 |
| 中断 | GICv3；timer 双核均匀；PCIe/Wi-Fi MSI、SPI NAND 全在 CPU0；NET_RX 软中断 CPU0 占主导 |
| 存储布局 | A/B 两个 45 MiB 槽 + 30 MiB `/Plugin`；当前 rootfs1 只读、100% 满；`/Plugin` 20% |
| 内核 | Linux **5.4.196** aarch64，`#2 SMP`，无 `/proc/config.gz`，out-of-tree 模块 |
| 用户态 | **32 位 ARM EABI**，glibc 2.26，BusyBox 1.17.2，iptables 1.4.13，iproute2-ss120521 |
| 防火墙 | IPv4/IPv6 均支持 filter/nat/mangle；IPv6 支持 REDIRECT/MARK/CONNMARK/mac；NAT66 存在但未启用 |
| 服务 | CSP `cspd`/`pc`/`sbusd`，`httpd` 80/443/8085/8086，`telnetd` 23，SSH 22 key-only，`mqtt` 7777，`idm_service` 23002，`uuplugin` 14554/16363 |

### 1.1 SoC / CPU / 调频 / 温度

| 项目 | 实测值 | 来源 / 说明 |
|---|---|---|
| 型号（boardtype） | **SR7100**，flag=1，vid=12 | `/proc/capability/boardtype` |
| 商品名 | 中兴巡天 BE5100（ZXSLC SR7100） | 设备型号 + 市场资料 |
| 固件描述 | `FwDescription: ZXSLC SR7110` | `/proc/zte/verinfo/fwdescription`；与 boardtype 不一致，见 §1.5 |
| SoC | **ZTE ZX279133** | `/proc/cpuinfo` `Hardware`；DT `model=ZTE 133`，`compatible=zte,133` |
| CPU 架构 | ARMv8-A，AArch64 内核 | `uname -m` = `aarch64` |
| CPU 核心 | **2 × Cortex-A53**，implementer `0x41`，part `0xd03`，revision r0p4 | `/proc/cpuinfo` |
| CPU 主频 | **1000 MHz 固定** | `boardtype cpufrequen=1000MHZ`；`clk_summary`：`clk1000m_cpu=1 GHz`、`a53_mclk=1 GHz` |
| 调频 | **无 cpufreq**；`/sys/devices/system/cpu/cpu*/cpufreq` 不存在 | 实测 |
| OPP 表 | 500 / 688 / 900 / 1000 / 1100 / 1200 / 1300 MHz；电压约 0.842 / 0.850 / 0.858 / 0.858 / 0.865 / 0.873 / 0.873 V | DT `opp_table0`；**未被 cpufreq 使用** |
| CPU 供电 | `cpu-supply` DT 查找存在；`pwm-regulator ... Failed to get PWM: -517`（deferred probe） | dmesg；无主动调压 |
| 缓存 | `cacheinfo: Unable to detect cache hierarchy for CPU 0` | dmesg；L1/L2 大小未暴露 |
| BogoMIPS | 50.00 | `/proc/cpuinfo`；仅参考，不代表性能 |
| 在线 CPU | `0-1` | `/sys/devices/system/cpu/online` |
| idle 状态 | 无 `cpuidle` 目录 | 实测；仅 WFI 级休眠 |
| 温度传感器 | `zx_pvt_sensor_cln22ulp` @ `10e70000.pvt`，启动日志 `Enabled with temp 0x1a1` | dmesg；无 `thermal_zone`/`hwmon` |
| 风扇 | 无 | `/sys` 无 fan 节点；被动散热 |
| 硬件看门狗 | `watchdogd` 内核线程存在；`kernel.panic=2` | `ps`、sysctl |
| 串口 | PL011 UART，`ttyAMA0` 115200n8 | cmdline、dmesg、inittab |
| RTC | 无有效 RTC；启动后时间为 1970 | `date`；依赖 CSP/NTP 校时 |

**CPU 结论**：这是一颗 2 核 A53、固定 1 GHz 的低功耗路由 SoC。DT 虽然给了 7 档 OPP，但当前固件没有注册 cpufreq，CPU 不会动态降频/超频；也没有 thermal zone，因此不存在用户态可读的 SoC 温度或温控策略。

### 1.2 加密指令与内核 crypto

`/proc/cpuinfo` 的 `Features` 只有：

```
fp asimd evtstrm crc32 cpuid
```

**没有** `aes`、`pmull`、`sha1`、`sha2`。结合 `/proc/crypto`、`/proc/kallsyms` 与 `/proc/self/auxv` 交叉核验：

| 证据 | 内容 | 含义 |
|---|---|---|
| `/proc/crypto` | `aes-arm64`（priority **200**）、`sha256-arm64-neon`（150）、`sha256-arm64`（125）、`ghash-neon`（150）、`sha1-generic`（100），均 `selftest: passed` | **全部为标量 / NEON 回退驱动**；没有任何 `aes-ce`（250）、`sha256-ce`（200）、`sha1-ce`（200）、`ghash-ce`（300）驱动注册 |
| `/proc/kallsyms` | 存在 `__aes_ce_encrypt`、`sha1_ce_update`、`pmull_gcm_encrypt/decrypt` 等符号 | 内核编译时开启了 `CONFIG_CRYPTO_*_ARM64_CE=y`，但模块初始化探测 CPU `ID_AA64ISAR0_EL1` 失败后**跳过注册** |
| `/proc/self/auxv` | 32 位 `AT_HWCAP = 0x0037b0d6`，**`AT_HWCAP2 = 0x00000010`**（仅 bit4 `HWCAP2_CRC32=1`；bit0 `AES`/bit1 `PMULL`/bit2 `SHA1`/bit3 `SHA2` 全为 0） | 与 `/proc/cpuinfo` `Features: fp asimd evtstrm crc32 cpuid` **完全一致** |

**结论（重要）**：

1. **ZX279133 硅片不具备 ARMv8 Crypto Extensions（AES/PMULL/SHA1/SHA2）**，仅具备标准 ARMv8 `fp`、`asimd`（NEON）与 `crc32`。Linux 5.4 的 `arch/arm64/crypto` 在有硬件 CE 时会注册 `*-ce`（优先级高于标量/NEON）；本机虽编入了 CE 代码但注册数为 0，与 `cpuinfo` 和 `AT_HWCAP2=0x10` 三重印证。
2. 因此无论是内核还是用户态（OpenSSL 1.1.1c、curl、dropbear、Go/Rust 代理），**均无硬件 AES-CE 加速**，加密吞吐受 2×Cortex-A53 @1 GHz 软/NEON 算力约束。
3. 用户态代理（如静态 Go 编译的 `mihomo`/`sing-box`/`xray`）自带用户态密码实现，不依赖内核 `/proc/crypto`；在无 AES-CE 但有 NEON（ASIMD）的 Cortex-A53 上，**ChaCha20-Poly1305** 往往比纯软件 AES-GCM 更具吞吐与 CPU 优势（实际以真机实测为准）。

**内核态 crypto 能力（仅影响内核态 IPsec / WireGuard / AF_ALG，不影响用户态自带密码库的代理）**：

| 算法 | 内核状态 | 说明 |
|---|---|---|
| AES（标量） / AES-GCM（NEON GHASH） | **内核可用（无 CE）** | `aes-arm64`（标量 T-table，prio 200）+ `ghash-neon`（NEON，prio 150）；`gcm(aes)` 首次分配时按需实例化 |
| ChaCha20（内核） | 仅通用 `chacha_block`/`hchacha_block` | kallsyms 有通用实现 |
| ChaCha20-Poly1305（内核） | **内核不可用** | `grep -ic poly1305 /proc/kallsyms` = **0**；影响内核态 IPsec/WireGuard，**不影响**用户态代理（自带密码库） |
| 独立 crypto 引擎 | **无** | 没有 `/dev/crypto`、没有 DMA crypto 引擎 |

### 1.3 内存 / NAND / 保留内存

| 项目 | 实测值 | 说明 |
|---|---|---|
| 物理内存 | **512 MiB** | `mem=512M`；boardtype `totalram=512M` |
| 内存厂商 | **Winbond** | boardtype `rammanu` |
| MemTotal | 422,640 KiB | `/proc/meminfo`；约 100 MiB（102,096 KiB）被内核/加速器保留 |
| 内核可用 | 422,192K / 524,288K，102,096K reserved | dmesg |
| Swap | 0 | 无 swap |
| NAND | **Foresee SPI NAND 128 MiB** | dmesg `spi-nand spi0.0: Foresee SPI NAND was found` |
| NAND 几何 | page 2048 B，OOB 64 B，erase block 128 KiB | dmesg / MTD sysfs |
| NAND ID | `flashid:ff,cd,71,71` / `cd,71,71,cd` | dmesg；具体颗粒料号未在用户态暴露 |
| SPI 频率 | 125 MHz | dmesg `spifc rate is set to 125000000` |
| ECC | sysfs `ecc_strength=1`，`bitflip_threshold=1` | 无 `ecc_stats` / `max_bitflips` 文件 |
| 坏块 | **mtd0–mtd10 全部 `bad_blocks=0`** | `/sys/class/mtd/mtd*/bad_blocks` |
| JFFS2 异常 | 启动时 1 处 data CRC 错误：`0x01d21a90`，read `0xf85fc5f8`，calc `0x6066fb3b` | dmesg；另有 3 处 empty flash，属正常擦除区 |
| 保留内存（主要） | WOE/Wi-Fi 35 MiB @ `0x9dd00000`；IDM 10 MiB @ `0x9b400000`；sehash 16 MiB @ `0x9be00000`；BMU 15 MiB @ `0x9ce00000` | dmesg |
| 加速器 | FFE/NPU 40,000 flows；WOE Wi-Fi offload；sehash 会话哈希 | dmesg、`/proc/zte/sys/ffe/ffeinfo` |

**NAND 结论**：颗粒为 Foresee 128 MiB，当前无坏块；但内核没有导出 ECC 统计，且启动日志出现 1 个 JFFS2 数据 CRC 错误。该错误不一定是坏块（可能是某个配置文件/日志节点损坏），但应纳入健康观察。根文件系统是只读 JFFS2，`/Plugin` 是可写 JFFS2。

### 1.4 PCIe / Wi-Fi 7

| 项目 | 实测值 | 说明 |
|---|---|---|
| PCIe 控制器 | `15200000.pcie`（ZTE ZX27913x） | DT / dmesg |
| Root Port | `0000:00:00.0`，ZTE `1cf2:2205`，class `0x060400` | `/sys/bus/pci/devices` |
| Root Port 链路 | **8 GT/s ×2（Gen3 x2）**，max 同 | `current_link_speed/width` |
| Wi-Fi 端点 | `0000:01:00.0`，MediaTek `14c3:7992`，class `0x028000` | `/sys/bus/pci/devices` |
| Wi-Fi 链路 | **8 GT/s ×2（Gen3 x2）** | 实测 |
| Wi-Fi 驱动 | `mt7992` + `mtk_pci` + `connac_if` + `mtk_hwifi` + `mt_wifi` | `/proc/modules` |
| Wi-Fi 芯片 | **MT7992**（Wi-Fi 7 双频） | dmesg `chip id: 7992` |
| 射频 | **2 个 radio**：phy0=2.4 GHz，phy1=5 GHz | `iw dev` / `iw phy` |
| 天线 | **5G：3T3R**（`Configured 0x7`）；**2.4G：2T2R**（`Configured 0x3`）；两 radio 均报告 `Available 0xf` | `iw phy` |
| 2.4G 能力 | HT20/HT40、HE40；EHT MCS map 为 20 MHz；2T2R；HE 2SS MCS 0–11 | `iw phy`；EHT map 虽列 3SS，但配置天线为 2T2R，按 2T2R 计 |
| 5G 能力 | EHT 20/40/80/160 MHz；EHT 3SS @ ≤80 MHz；HE 2SS；160 MHz 下 MCS 8–11 未宣告 | `iw phy` EHT/HE MCS/NSS 表 |
| 加密 | WEP/TKIP/CCMP-128/256、GCMP-128/256、CMAC/GMAC-128/256 | `iw phy`；SAE（WPA3）已确认 |
| 当前信道 | 2.4G ch3 / 40 MHz；5G ch44 / 160 MHz | `iw dev`（采集时环境） |
| 当前 BSS | `wlan0`=2.4G 主 SSID，`wlan3`=2.4G Mesh，`wlan4`=5G 主 SSID，`wlan7`=5G Mesh；`apcli0/1` 为 station（down） | `iw dev`；SSID 已脱敏 |
| 接口模式 | IBSS / managed / AP；**无 monitor** | `iw phy` |
| 扫描限制 | `max # scan SSIDs: 1` | `iw phy` |
| 固件 | `WIFI_RAM_CODE_MT7992_1_1.bin`、`WIFI_MT7992_PATCH_MCU_1_1_hdr.bin`、`WIFI_MT7992_PHY_RAM_CODE_1_1.bin`、`WIFI_MT7992_WACPU_RAM_CODE_1_1.bin`、`WIFI_RAM_CODE_MT7992_1_1_TESTMODE.bin`、`wf_rom.bin` | `/kmodule/lib/firmware` |
| 固件构建 | WM/DSP/WA/HW-SW 均 2025-03-10 | dmesg |
| SKU 字符串 | `#2.MT7992-BE6500-7978-7979`、`#6.MT7992-BE5040-7976C` | dmesg；BE5040 与 BE5100 产品级别吻合，BE6500 可能是共用 RF profile |

**PCIe 结论**：MT7992 走 Gen3 x2，理论单向约 2 GB/s，足够 Wi-Fi 7 双频；IRQ 28 同时承载 PCIe PME/AER 和 MT7992 MSI，实际中断全部落在 CPU0（见 §6）。

### 1.5 以太网口与 PHY（重点纠偏）

这是本次采集最重要的纠正项：**本机不是 2.5G 口版本，而是 3 口全千兆的 SR7100 基础版。**

| 证据 | 内容 |
|---|---|
| boardtype | `type=SR7100`，不是 Pro+ 的 `SR7110` |
| 端口能力 | `sw_uni_count=3`，`sw_uni_mask=0x7`，`sw_all_port_count=6` |
| WAN 角色 | `sw_wan_port=0`，`sw_wan_mask=0x1`，`wan_logicport=0`，`sw_set_uni_as_wan uni=0` |
| Linux 接口 | `eth0, uni0`；`eth1, uni1`；`eth2, uni2` |
| CSP 端口表 | `eth0/eth1/eth2` 全部 **1000Mbps full**，AutoNeg=1 |
| 2.5G 尝试 | dmesg：`mode_eth_2p5gbase_x_cfg` → `com pll lock failed!` → `serdes init failed because the pll or cdr is not lock` |
| 2.5G 时钟 | `pll_fpp_2500m_clk` 标称 2.5 GHz；`clk_summary` 可见，但 PLL 未锁定 |
| PHY | `xmac type rlt8226, xmac_phy_id[0] 1`；`r8226b_phy_probe ... Done`，初始化重试 4 次后 `R8226b init success` |
| 实际链路 | `mac 1 phy status changed: 1000M full-duplex`；`mac 0/2 link down` |
| 市场规格 | 基础版 BE5100 = 3 个千兆口；Pro+（SR7110）= 2×2.5G + 2×千兆 |

**端口映射（按当前固件逻辑顺序）**：

| 物理口（逻辑） | Linux netdev | Switch UNI | 当前角色 | 速率 | 状态 | 备注 |
|---|---|---|---|---|---|---|
| WAN | `eth0` | UNI0 | WAN | **1000M** | NO-CARRIER / down | 未接网线；不在 `br0` |
| LAN1 | `eth1` | UNI1 | LAN | **1000M full** | UP | 唯一 link-up 口；在 `br0` |
| LAN2 | `eth2` | UNI2 | LAN | **1000M** | down | 在 `br0` |

- `portinfo` 的 `wan=16, lan=3` 是能力/位掩码计数，不等于当前桥接成员数；当前只有 UNI1/UNI2 作为 LAN 进入 `br0`。
- `eth0/1/2` 是 ZTE switch 驱动创建的**虚拟 netdev**，没有 `/sys/class/net/ethX/device`，因此 `speed/duplex` sysfs 返回 `EINVAL`；端口速率以 `/proc/capability/ethernetmac` 和 dmesg 为准。
- RTL8226B 本身是 2.5G 能力 PHY，且启动日志显示 `R8226b init success`；但在未用 2.5G 对端实测且 CSP 仍报告 3×1000M 前，**仍按 3×1000M 处理，不得将任一口标为已验证 2.5G 口**。
- 如果这台机器实际应为 Pro+，则 boardtype/固件与硬件不一致，需要拆机看 PCB/PHY 数量；按当前用户态证据，它表现为 SR7100 基础版。

---

## 2. 存储分区与 A/B 双槽布局

### 2.1 MTD 分区表（权威，按 sysfs offset/size）

| MTD | 名称 | 起始 offset | 大小 | 擦除块 | 文件系统 / 挂载 | 当前占用 | 备注 |
|---|---|---:|---:|---:|---|---:|---|
| mtd0 | whole flash | `0x00000000` | 128 MiB | 128 KiB | — | — | 整片 NAND |
| mtd1 | bootloader | `0x00000000` | 1 MiB | 128 KiB | — | — | U-Boot/引导 |
| mtd2 | tags | `0x00100000` | 1 MiB | 128 KiB | — | — | 启动参数/标签 |
| mtd3 | wifi | `0x00200000` | 2 MiB | 128 KiB | JFFS2 `/wlan` rw | 428 KiB / 21% | Wi-Fi 校准/配置 |
| mtd4 | usercfg | `0x00400000` | 2 MiB | 128 KiB | JFFS2 `/usercfg` rw | 496 KiB / 24% | 用户配置 |
| mtd5 | defcfg | `0x00600000` | 2 MiB | 128 KiB | JFFS2 `/defcfg` rw | 504 KiB / 25% | 默认配置 |
| mtd6 | kernel1 | `0x00800000` | 45 MiB | 128 KiB | — | — | Slot A 整槽窗口 |
| mtd8 | rootfs1 | `0x00e40000` | 28.625 MiB | 128 KiB | JFFS2 `/` ro | 29,312 KiB / 100% | **嵌套在 kernel1 内**；当前根 |
| mtd7 | kernel2 | `0x03500000` | 45 MiB | 128 KiB | — | — | Slot B 整槽窗口 |
| mtd9 | rootfs2 | `0x03500000` | 45 MiB | 128 KiB | — | — | 与 kernel2 同窗口；备份根 |
| mtd10 | Plugin | `0x06200000` | 30 MiB | 128 KiB | JFFS2 `/Plugin` rw | 6,292 KiB / 20% | 插件/自启 |

> **为什么有重叠窗口？** 这是 ZTE 的 A/B 设计，不是分区表错误：`kernel1`/`kernel2` 是 45 MiB 的整槽窗口，`rootfs1` 是 Slot A 内从 `0xE40000` 开始的 JFFS2 子分区；`rootfs2` 则直接以整个 Slot B 为窗口。`/proc/mtd` 只给大小，`/sys/class/mtd/mtdX/offset` 才给出真实偏移。DT 里的 `partition@rootfs0/1` 是通用标签，范围有重复，不能当作实际 MTD 表使用。

### 2.2 A/B 双槽布局

```
0x00000000  ┌──────────────────────────────┐
            │ bootloader        1 MiB      │ mtd1
0x00100000  ├──────────────────────────────┤
            │ tags              1 MiB      │ mtd2
0x00200000  ├──────────────────────────────┤
            │ wifi              2 MiB      │ mtd3  /wlan
0x00400000  ├──────────────────────────────┤
            │ usercfg           2 MiB      │ mtd4  /usercfg
0x00600000  ├──────────────────────────────┤
            │ defcfg            2 MiB      │ mtd5  /defcfg
0x00800000  ├──────────────────────────────┤
            │ Slot A (45 MiB)              │
            │  kernel  0x00800000-0x00E40000 (6.25 MiB)
            │  rootfs1 0x00E40000-0x02AE0000 (28.625 MiB)  ← 当前根
            │  header  0x02AE0000
0x03500000  ├──────────────────────────────┤
            │ Slot B (45 MiB)              │
            │  kernel  0x03500000-0x03B40000 (6.25 MiB)
            │  rootfs2 0x03B40000-0x06200000 (38.75 MiB)  ← 备份根
            │  header  0x057E0000
0x06200000  ├──────────────────────────────┤
            │ Plugin            30 MiB     │ mtd10 /Plugin
0x08000000  └──────────────────────────────┘
```

| 项目 | Slot A（当前） | Slot B（备份） |
|---|---|---|
| 槽范围 | `0x00800000`–`0x03500000`（45 MiB） | `0x03500000`–`0x06200000`（45 MiB） |
| kernel 起始 | `0x00800000` | `0x03500000` |
| rootfs 起始 | `0x00E40000` | `0x03B40000` |
| version header | `0x02AE0000` | `0x057E0000` |
| 当前标志 | `IsCurrentVersion=1` | `IsCurrentVersion=0` |
| 坏槽标志 | `curverIsBad=0` | `backverIsBad=0` |
| 启动选择 | `bootPara.bootWhichImg=0` | — |
| 版本状态 | `curverSerialNumber=3`（这是槽序号，不是设备 SN） | `backverSerialNumber=3` |
| 最大版本数 | `maxversionum=3` | — |
| 加载模式 | `loadtype=3`（normal） | — |
| 版本开关 | `versionopenorclose=close` | — |

**启动链**：`bootloader → tags → kernel1 → rootfs1`；升级/回滚时使用 `kernel2/rootfs2`。当前两个槽的 `IsBad` 都是 0，说明备份槽未被标记为坏。

### 2.3 文件系统与挂载

| 挂载点 | 设备 | 类型 | 选项 | 大小 | 已用 | 说明 |
|---|---|---|---:|---:|---:|---|
| `/` | `/dev/root`（mtdblock8） | JFFS2 | `ro,relatime` | 29,312 KiB | 100% | 只读根；无 overlay |
| `/kmodule` | `/dev/loop0` | SquashFS | `ro` | 20,480 KiB | 100% | 内核模块 + 用户态库 + 固件 |
| `/var` | tmpfs | tmpfs | `size=51200k` | 50 MiB | 0% | 运行态日志/状态 |
| `/tmp` | tmpfs | tmpfs | `size=20480k` | 20 MiB | 0% | 临时 |
| `/tracelog` | tmpfs | tmpfs | `size=2048k` | 2 MiB | 0% | 跟踪日志 |
| `/DPITMP` | tmpfs | tmpfs | `size=61440k` | 60 MiB | 0% | DPI 特征库解压 |
| `/usercfg` | mtdblock4 | JFFS2 | `rw` | 2 MiB | 24% | 用户配置 |
| `/defcfg` | mtdblock5 | JFFS2 | `rw` | 2 MiB | 25% | 默认配置 |
| `/wlan` | mtdblock3 | JFFS2 | `rw` | 2 MiB | 21% | Wi-Fi 校准 |
| `/Plugin` | mtdblock10 | JFFS2 | `rw` | 30 MiB | 20% | 插件/自启 |
| `/dev` | devtmpfs | devtmpfs | `rw` | 211,096 KiB | 0% | B2b 脚本挂载，提供 devpts |
| `/dev/pts` | devpts | devpts | `rw` | — | — | SSH PTY |

支持的文件系统：`ext2/ext3/ext4`、`squashfs`、`ntfs`、`jffs2`、`ubifs`、`overlay`、`fuse`、`fuseblk`。当前根不是 UBI/UBIFS，而是 **JFFS2 on raw NAND**；`/kmodule` 是 SquashFS on loop。

### 2.4 闪存健康与只读证明

| 检查 | 结果 |
|---|---|
| `df -k /Plugin` 采集前（00:15:31） | 30,720 KiB total，**6,292 KiB used**，24,428 KiB available，20% |
| `df -k /Plugin` 采集后（00:24:05） | 30,720 KiB total，**6,292 KiB used**，24,428 KiB available，20% |
| 差值 | **0 KiB**（未写闪存） |
| 所有 MTD 坏块 | **0** |
| `ecc_stats` | 文件不存在（内核未导出） |
| `max_bitflips` | 文件不存在 |
| `bitflip_threshold` | 1 |
| JFFS2 CRC 错误 | 1 处，`0x01d21a90`（rootfs1） |
| JFFS2 empty flash | 3 处，`0x0017b93c`、`0x0159782c`、`0x01d22220`（正常） |

> 本次所有采集命令均为 `cat`/`ls`/`find`/`grep`/`sed`/`awk`/`hexdump`/`df`/`ps`/`netstat`/`iw`/`ip`/`iptables -S` 等只读操作；没有执行 `sendcmd DB set/save`、`setmac`、`fw_flashing`、`reboot`。`/Plugin` 用量前后完全一致。

---

## 3. 内核与网络栈能力矩阵

### 3.1 内核 / ABI / 文件系统

| 项目 | 值 |
|---|---|
| 内核 | Linux **5.4.196** `#2 SMP`，构建于 2025-04-29 14:19:35 CST |
| 工具链 | gcc 5.3.1 20160412（Buildroot 2017.05） |
| 内核架构 | **aarch64**（64 位） |
| 用户态架构 | **32 位 ARM EABI**（ELF32，machine `0x28`） |
| 64 位 loader | `/lib/ld-linux-aarch64.so.1` 存在（ELF64），但主用户态库是 32 位；未见 64 位 libc 配套 |
| cmdline | `console=ttyAMA0,115200n8 root=/dev/mtdblock8 ro rootfstype=jffs2 mem=512M serial=close pcie_pme=nomsi` |
| `/proc/config.gz` | **不存在**（内核未开 IKCONFIG） |
| 模块 | 大量 out-of-tree 模块；内核被 taint（`(O)`） |
| 文件系统 | ext2/3/4、squashfs、ntfs、jffs2、ubifs、overlay、fuse、fuseblk |
| 网络虚拟化 | TUN/TAP、IFB（`ifb0/1`）、bridge、vlan match、sit/ip6tnl |
| 调试 | debugfs 已挂载；`clk_summary` 可读；`/sys/kernel/debug/mtk_hwifi`、`ieee80211` 存在；无 switch debugfs |

**关键工程约束**：原厂用户态与运行库为 32 位 ARM（glibc 2.26），**不能运行动态链接的 aarch64 二进制**（缺少 64 位 libc 与共享库）。但因内核本身是 aarch64，**完全静态链接的 64 位 aarch64 ELF 可以原生执行**（已实机验证）。现有 `cspd`、`httpd`、`curl`、`dropbear`、`busybox` 均为 ELF32 ARM；若开发需动态链接或极小体积的工具则应使用 `arm-linux-gnueabi`/`arm-linux-gnueabihf` 匹配 glibc 2.26。

### 3.2 crypto 能力矩阵

| 能力 | 内核注册驱动 | 硬件 CE | 说明 |
|---|---|---|---|
| AES-128/192/256 块密码 | ✅ `aes-arm64`（prio 200，标量） | ❌ 无 `aes-ce` | 非 CE 标量汇编实现；ECB/CBC/CTR 按需实例化 |
| AES-GCM | ⚠️ `aes-arm64` + `ghash-neon` | ❌ 无 `gcm-aes-ce` | 无 PMULL/AES-CE，仅标量+NEON 回退 |
| SHA-1 | ✅ `sha1-generic`（prio 100） | ❌ 无 `sha1-ce` | `sha1_ce_*` 符号虽在内核但未注册 |
| SHA-256 | ✅ `sha256-arm64-neon`（150）、`sha256-arm64`（125）、generic（100） | ❌ 无 `sha256-ce` | NEON 优先级最高 |
| SHA-224/384/512 | ✅ `sha224/384/512-arm64` | ❌ | 内核标量/NEON 可用 |
| GHASH | ✅ `ghash-neon`（prio 150） | ❌ 无 `ghash-ce`/PMULL | NEON 回退；`pmull_ghash_*` 符号未激活 |
| ChaCha20（内核） | ⚠️ 仅通用 `chacha_block`/`hchacha_block` | — | 无 CE |
| ChaCha20-Poly1305（内核） | ❌ 无 `poly1305` 符号 | — | 仅影响内核态 IPsec/WireGuard；**用户态代理自带密码库不受此限** |
| 独立 crypto 引擎 | ❌ | — | 无 `/dev/crypto`、无 DMA 引擎 |

### 3.3 IPv4 netfilter

| 项目 | 值 |
|---|---|
| 用户态 | `iptables v1.4.13` |
| 表 | `filter`、`nat`、`mangle` |
| 自定义 target | `SetConnPrio`、`SETDEV`、`CHECKSUM`、`DNAT`、`SNAT`、`CONNMARK`、`MARK`、`FULLCONENAT`、`DNSMASQ`、`URLACCEPT`、`URLREDIRECT`、`REJECT`、`ERROR`、`TCPMSS`、`MASQUERADE`、`REDIRECT`、`NETMAP`、`LOG`、`TOS`、`DSCP` |
| 自定义 match | `appid`、`limitperip`、`state`、`physdev`、`mac`、`limit`、`connbytes`、`connmark`、`mark`、`dns`、`floodmatch`、`psd`、`devwlo`、`devwl`、`urlfilter`、`icmp`、`vlanmark`、`tcpmss`、`multiport`、`iprange`、`tos`、`dscp`、`udplite`、`udp`、`tcp` |
| 默认策略 | INPUT/FORWARD/OUTPUT 均为 **ACCEPT**；实际过滤靠 CSP 自定义链 |
| 连接跟踪 | `nf_conntrack_max=20000`，`nf_conntrack_count=282`；TCP established 7500 s，UDP 30 s |
| NAT | `nat` 表有 `dnat_for_nat_custom`、`PortMapping`、`dmz`、`upnp`、`nat_for_if`、`natloop_upnp` 等链；当前 WAN 未连接，规则基本为空 |
| mangle | `PREROUTING` → `lanbindwan`、`PolicyRoute`、`acl_prerouting`；`FORWARD` TCPMSS clamp |
| FFE/NPU | 40,000 flows，NPU enable=1，slowpath 1,074,265；IPv4/6 TCP/UDP/multicast 能力位齐全；raw 有计数，但 NPU cap 表未展开 |

**IPv4 防火墙链结构（简化）**：

```
INPUT
 ├─ IsolateInput
 ├─ fwinput_pre      # ICMP 限速/非法类型、224/4 放行
 ├─ 6rd
 ├─ fwports_pre
 ├─ srvcntrl         # 访客 wlan1/wlan5 的管理端口阻断
 ├─ srvdrop          # 从 devwl(WAN) 丢弃 80/443/23
 ├─ fwports
 ├─ gstblock
 ├─ fwdos            # INVALID/NEW + psd 源端口扫描防护
 └─ fwinput          # devwl 仅放行 ESTABLISHED/RELATED，其余 DROP

FORWARD
 ├─ IsolateLocalForward / IsolateForwardService
 ├─ acl_forward
 ├─ drop_no_nat
 ├─ macfilter
 ├─ dpifilter
 ├─ parent_control
 ├─ wbfilter_main
 ├─ fwforward_pre     # 224/4 放行；169.254/16 从 br+ 丢弃；ICMP 非 echo 放行
 ├─ algfilter
 ├─ upnp
 ├─ ipfilter
 ├─ pm_spi_passthrough / dmz_spi_passthrough
 └─ fwforward         # devwl 仅放行 ESTABLISHED/RELATED，其余 DROP

NAT PREROUTING
 ├─ dnat_for_nat_custom
 ├─ srvcntrl
 ├─ fwports
 ├─ pm_remote_export / pm_remote / pm_export
 ├─ PortMapping
 ├─ upnp
 ├─ dmz
 └─ scdrop

NAT POSTROUTING
 ├─ natloop_upnp
 └─ nat_for_if
```

> `iptables -S` 在 WAN 未连接时显示大量空自定义链；实际规则由 CSP 在拨号/上网配置后动态插入。不要用当前空链判断“没有防火墙”。

### 3.4 IPv6 netfilter

| 项目 | 值 |
|---|---|
| 用户态 | `ip6tables v1.4.13` |
| 表 | `filter`、`nat`、`mangle`（IPv6 NAT 表存在） |
| 自定义 target | `SetConnPrio`、`SETDEV`、`CHECKSUM`、`DNAT`、`SNAT`、`CONNMARK`、`MARK`、`REJECT_EXTEND`、`REJECT`、`ERROR`、`TCPMSS`、`MASQUERADE`、`REDIRECT`、`NETMAP`、`LOG`、`TOS`、`DSCP` |
| 自定义 match | `appid`、`limitperip`、`state`、`physdev`、`mac`、`limit`、`connbytes`、`connmark`、`mark`、`dns`、`psd6`、`devwlo`、`devwl`、`urlfilter6`、`icmp6`、`vlanmark`、`tcpmss`、`multiport`、`iprange`、`tos`、`dscp`、`udplite`、`udp`、`tcp` |
| 默认策略 | ACCEPT |
| 转发 | `net.ipv6.conf.all.forwarding=1`；`br0.forwarding=1` |
| `disable_ipv6` | 0 |
| `accept_ra` | 1 |
| NAT66 | `nat` 表只有 `nat66_post` 链，当前无规则；**能力存在但未启用** |
| 与 IPv4 差异 | IPv6 没有 `FULLCONENAT`、`DNSMASQ`、`URLACCEPT`、`URLREDIRECT` target；其余 NAT/标记/重定向能力对等 |

**IPv6 filter 链结构（简化）**：

```
INPUT
 ├─ IsolateInput
 ├─ fwinput_pre
 │   ├─ icmpv6_filter   # 丢弃 type 1-4、129
 │   ├─ UDP 546 放行（DHCPv6）
 │   ├─ ff00::/8 放行
 │   └─ 非 echo-request ICMPv6 放行
 ├─ dslite
 ├─ fwports_pre
 ├─ srvcntrl / srvdrop / fwports
 ├─ fwdos              # psd6 端口扫描防护
 └─ fwinput            # devwl 仅放行 ESTABLISHED/RELATED

FORWARD
 ├─ IsolateLocalForward / IsolateForwardService
 ├─ macfilter / dpifilter / parent_control / wbfilter_main
 ├─ fwforward_pre
 │   ├─ icmpv6_filter
 │   ├─ err_filter     # 丢弃 133-137、::/96、::ffff:0.0.0.0/96
 │   ├─ ff00::/8 放行
 │   ├─ ULAFilter
 │   └─ ipfilter
 └─ fwforward         # devwl 仅放行 ESTABLISHED/RELATED

MANGLE PREROUTING
 ├─ lanbindwan
 ├─ PolicyRoute
 ├─ V6WanSrcAddrFilter
 └─ V6LanSrcAddrFilter  # fe80::/64 放行，其余 REJECT_EXTEND icmp6-policy-drop
```

**IPv6 结论**：IPv6 防火墙能力与 IPv4 基本对等，支持 `REDIRECT`、`MARK`、`CONNMARK`、`mac`、`physdev`、`appid`、`urlfilter6`、`psd6`，可以做出与 IPv4 类似的策略路由/NAT/端口映射。明确缺口是 `FULLCONENAT`、`DNSMASQ`、`URLACCEPT`、`URLREDIRECT` target；`nat66_post` 目前为空，说明原厂没有启用 NAT66。

### 3.5 sysctl / conntrack / 队列

| 键 | 值 | 说明 |
|---|---|---|
| `net.ipv4.ip_forward` | **0** | 当前 WAN 未连接；CSP 可能在上网配置后置 1 |
| `net.ipv4.conf.all.forwarding` | 0 | 同上 |
| `net.ipv4.conf.br0.forwarding` | 1 | 桥内转发 |
| `net.ipv4.conf.eth0/eth1.forwarding` | 0 | — |
| `net.ipv4.conf.all.rp_filter` | 0 | 宽松 |
| `net.ipv4.conf.default.rp_filter` | 0 | 宽松 |
| `net.ipv4.conf.br0.rp_filter` | **1** | 严格 |
| `net.ipv4.conf.eth0.rp_filter` | 0 | 宽松 |
| `net.ipv4.conf.pon.rp_filter` | 0 | 宽松 |
| `net.ipv4.tcp_congestion_control` | `cubic` | 无 BBR |
| `net.ipv4.tcp_available_congestion_control` | `reno cubic` | 仅两种 |
| `net.ipv4.tcp_fastopen` | 1 | 客户端 TFO |
| `net.ipv4.ip_local_port_range` | 32768–60999 | 默认 |
| `net.ipv4.ipfrag_high_thresh` | 4,194,304 | 4 MiB |
| `net.ipv4.ipfrag_low_thresh` | 3,145,728 | 3 MiB |
| `net.netfilter.nf_conntrack_max` | **20,000** | 对 40k FFE flows 偏低 |
| `net.netfilter.nf_conntrack_count` | 282 | 采集时 |
| `net.netfilter.nf_conntrack_tcp_timeout_established` | 7500 s | 约 2h5m |
| `net.netfilter.nf_conntrack_udp_timeout` | 30 s | — |
| `net.core.rmem_max` / `wmem_max` | 229,376 | 224 KiB，偏低 |
| `net.core.rmem_default` / `wmem_default` | 229,376 | 同上 |
| `net.core.dev_weight` | 64 | — |
| `net.ipv6.conf.all.forwarding` | **1** | IPv6 路由开启 |
| `net.ipv6.conf.all.disable_ipv6` | 0 | — |
| `net.ipv6.conf.all.accept_ra` | 1 | — |
| `net.ipv6.conf.br0.forwarding` | 1 | — |
| `vm.min_free_kbytes` | 5,000 | `/etc/rc` 设置 |
| `vm.overcommit_memory` | 0 | 启发式 overcommit |
| `vm.swappiness` | 60 | 无 swap |
| `kernel.panic` | 2 | panic 后 2 s 重启 |
| `kernel.printk` | 7 4 1 7 | 控制台日志级别 |

**队列/流量整形**：`sw`、`pon`、`idm`、`eth0/1/2`、`wlan*` 使用 `fq_codel`；`br0`/`lo` 为 `noqueue`。`tc` 可用，内核有 `u32` classifier/actions、IFB，可做 ingress shaping。

### 3.6 策略路由与桥

**ip rule**：

```
0:     from all lookup local
1:     from all lookup table.csp_lan
2:     from all fwmark 0xfe prohibit
20001: from all fwmark 0xa lookup table.DEV.IP.IF1
20002: from all fwmark 0xa lookup table.DEV.IP.IF1 prohibit
20011: from all fwmark 0xb lookup table.DEV.IP.IF2
20012: from all fwmark 0xb lookup table.DEV.IP.IF2 prohibit
32760: from all lookup 90
32766: from all lookup main
32767: from all lookup default
```

**当前路由**（WAN 未连接）：

```
192.168.5.0/24 dev br0 table table.csp_lan scope link src 192.168.5.1
192.168.5.0/24 dev br0 table table.DEV.IP.IF1 scope link src 192.168.5.1
192.168.5.0/24 dev br0 proto kernel scope link src 192.168.5.1
default dev br0 table 2 metric 1024
fe80::/64 dev br0 table table.DEV.IP.IF1 metric 1024
default dev br0 table table.DEV.IP.IF1 metric 1024
```

- 策略路由由 CSP 使用 fwmark `0xa`/`0xb` 绑定 WAN 接口；`0xfe` 为 prohibit。
- `table.csp_lan`、`table.DEV.IP.IF1/2`、表 `90` 是自定义表名。
- `br0`：`eth1`、`eth2`、`wlan0`、`wlan3`、`wlan4`、`wlan7`；STP **关闭**；`br0` 地址 `192.168.5.1/24`，IPv6 link-local `fe80::5/128`。
- `br0` 与 `eth0/1/2`、`wlan0` 共享同一个 MAC；`wlan4`/`wlan3`/`wlan7` 使用派生地址（均已脱敏）。这是 ZTE 的桥接设计，不是异常。

---

## 4. 用户态与中兴 CSP 全景

### 4.1 版本与工具链

| 组件 | 版本 / 说明 |
|---|---|
| 用户态 ABI | **32 位 ARM EABI**（ELF32, machine 0x28） |
| glibc | **2.26**（Buildroot），`ld-2.26.so`，`libc-2.26.so` |
| BusyBox | **1.17.2**（2025-04-29 构建），412,972 B |
| curl | **7.59.0**，libcurl/7.59.0，OpenSSL/1.1.1c，zlib/1.2.11 |
| iptables/ip6tables | **1.4.13** |
| iproute2 | **ss120521**（2012 年） |
| iw | **5.19** |
| 内核 | 5.4.196，aarch64 |
| CSP | **V4.0.00**，构建 2025-04-29 14:15:17 |
| 固件 | `V1.0.0.3B7.8000`，`verdate=20250429144456` |
| Bootloader | `V1.0.0` |
| 硬件版本 | `V1.0.0` |
| 文件系统工具 | BusyBox `mount/df/find/sed/awk/grep/hexdump/wget` 等 |
| 缺失工具 | `head`、`tail`、`sort`、`uniq`、`sysctl`、`openssl`、`ethtool`、`lspci`、`md5sum`、`sha256sum`、`du`、`opkg`、`ubus`、`uci`、`procd` |
| 可用外部工具 | `tcpdump`、`tc`、`ebtables`、`iptables`、`ip6tables`、`iw`、`devmem2`、`phtest`、`switchtst`、`sendcmd`、`setmac`、`boot_flashing`、`fw_flashing`、`upgradetest`、`memtest`、`diagget`、`diagput_v3`、`logcat`、`mqtt`、`multiapd`、`hostapd`、`dnsmasq`、`upnpd`、`telnetd`、`httpd` |

> **脚本注意事项**：BusyBox 没有 `head/tail/sort/uniq`，现有工程脚本应使用 `sed -n '1,20p'`、`awk`、`grep` 替代；`sysctl` 命令不存在，读写 `/proc/sys/...`；`ethtool` 不存在，端口速率看 `/proc/capability/ethernetmac` 或 dmesg；`netstat` 不支持 `-p`，端口到 PID 的映射需读 `/proc/*/fd`（原始记录 §STAGE 10 有示例）。

### 4.2 启动链

```
BootROM → bootloader(mtd1) → tags(mtd2)
        → kernel1 @0x00800000
        → rootfs1 @0x00E40000 (JFFS2, ro)
        → /etc/inittab
             ::sysinit:/etc/rc
             ::respawn:/sbin/getty ttyAMA0 115200
        → /etc/rc
             mount proc/tmpfs, mount -a
             phtest mdio write ... (原厂 PHY 寄存器初始化)
             loadtype=3 → /etc/init.norm
        → /etc/init.norm
             mount /usercfg /defcfg /wlan /Plugin
             insmod bspdriver, shellproc, zx279051, rlt8226b,
                    plat_132, np, cpu_ctrl, peripheral, zx_ponreg,
                    switch, pcie_load_kernel
             ifconfig pon/sw/idm up
             /sbin/initwifi
             insmod xdpi
             pc &            # CSP 进程控制
```

- 没有 systemd/procd/ubus/uci/opkg；这是 ZTE CSP 的 BusyBox init 体系。
- `telnetd` 在 `init.norm` 中被注释掉，但当前进程存在；说明由后续 CSP/服务启动（具体启动者未定位）。
- `/etc/init.d` 只有一个 `servicecapability`，内容是工作模式配置，不是 SysV 脚本。
- `getty` 常驻 `ttyAMA0`，UART 控制台可用于救援（但本次未使用）。

### 4.3 进程 / 端口 / 服务表

| PID | 进程 | 监听 / 端口 | 角色 |
|---:|---|---|---|
| 1 | `init` | — | BusyBox init |
| 169 | `getty` | `ttyAMA0` | 串口控制台 |
| 171 | `pc` | — | CSP 进程控制 |
| 172 | `logcat` | — | 日志采集 |
| 173 | `cspd` | Unix sbus（无 TCP listener） | CSP 核心 |
| 174 | `rpcAgent` | — | RPC 代理 |
| 562 | `diagnose` | — | 诊断 |
| 563 | `sbusd-adaptor` | `/var/tmp/sbus_*` | 消息总线适配 |
| 564 | `log_upload` | — | 日志上传 |
| 565 | `idm_service` | `0.0.0.0:23002` | IDM/智能组网 |
| 654 | `mqtt` | `0.0.0.0:7777` | 云 MQTT |
| 691/697 | `sbusd` | Unix | 消息总线 |
| 782 | `httpd` | `0.0.0.0:80`, `0.0.0.0:443`, `0.0.0.0:8085`, `0.0.0.0:8086` | Web UI/API |
| 783 | `telnetd` | `0.0.0.0:23` | **Telnet 服务（安全风险）** |
| 784 | `upnpd` | — | UPnP IGD |
| 785 | `cmd` | — | CLI/命令服务 |
| 786 | `laninfo` | — | LAN 信息 |
| 787 | `dnsdiag` | — | DNS 诊断 |
| 788/789/790/791 | `uuplugind`/`owdplugind`/`ybbplugind`/`owjdxbplugind` | — | 插件守护 |
| 826/829 | `owdpts` | — | OWD PTS 插件 |
| 858/884 | `uuplugin` | `192.168.5.1:14554`, `192.168.5.1:16363`, `127.0.0.1:42733`, `127.0.0.1:43641` | UU 加速器 |
| 867 | `multiapd` | — | EasyMesh |
| 900 | `ld-linux.so.3`（dropbear） | `192.168.5.1:22`, `127.0.0.1:22` | SSH（key-only） |
| 944 | `dnsmasq` | `0.0.0.0:53/67`, `fe80::5:53` | DNS/DHCP |
| 1036 | `hostapd` | — | Wi-Fi AP |
| 1028-1035 | `RtmpCmdQTask_00` 等 | — | MT7992 Wi-Fi 内核线程 |
| 1234-1238 | `RtmpCmdQTask_01` 等 | — | 5G radio 线程 |
| 2824 | `ld-linux.so.3` | — | 另一个 32 位 loader 进程（插件） |

**Unix sockets**（`netstat -lnx`）：

```
/var/tmp/sbus_getset_files
/var/tmp/sbus_unix_socket
/var/tmp/service_unix_socket_IDM_MASTER_DEV
/var/tmp/service_unix_socket_IDM_SLAVE_DEV
```

**UDP listeners**：`53/67`（dnsmasq）、`547`（DHCPv6 客户端）、`8887`、`15683-15685`、`15924`、`34078`、`38733`、`33926`、`43152`、`50841`、`49157` 等动态端口（UU/MQTT/STUN 等）。

> **端口映射方法**：BusyBox `netstat` 不支持 `-p`，本次通过 `/proc/net/tcp` 的监听 inode 与 `/proc/*/fd` 的 `socket:[inode]` 反查 PID；原始记录 §STAGE 10 保留了完整映射。

### 4.4 中兴 `/proc/zte` 树

```
/proc/zte
├── bbx
│   ├── addr              (write-only)
│   ├── backup
│   ├── record
│   ├── BootRecord
│   └── regLastPrintItem  (write-only)
├── sys
│   ├── ffe
│   │   ├── cmd
│   │   ├── npu
│   │   ├── hash
│   │   ├── ffeinfo
│   │   ├── ipv4_mc / ipv6_mc
│   │   ├── ipv4_raw / ipv6_raw
│   │   ├── ipv4_tcp / ipv6_tcp
│   │   ├── ipv4_udp / ipv6_udp
│   │   ├── learnlist
│   │   ├── scripts
│   │   └── sharedata
│   └── qos
│       ├── qos
│       └── qos_policer
├── verinfo
│   ├── bootVersion
│   ├── cspversion
│   ├── cspversionheader  (opaque binary)
│   ├── fwdescription
│   ├── hardVersion
│   ├── loadtype
│   ├── otherbootVersion
│   ├── othersoftVersion
│   ├── softVersion
│   ├── verdate
│   ├── versionopenorclose
│   └── versionstates
└── ledkey_m
    ├── key
    ├── led
    ├── ledhook
    └── errcount          (streaming node; do not cat)
```

- `ffeinfo`：FFE 3.6.6，max 40,000 flows，NPU enable=1，slowpath 1,074,265，overflow 0。
- `versionstates`：A/B 槽地址、当前槽、坏槽标志、maxversionum=3。
- `errcount` 是流式 proc 节点，`cat` 会持续输出空白（本次采集曾触发一次失控输出，已停止并排除）。后续采集应避免直接 `cat`，只用 `ls`/`stat` 或限定读取。

### 4.5 `/Plugin` 布局与 B2b 自启

| 路径 | 大小 | 状态 | 说明 |
|---|---:|---|---|
| `/Plugin` | 30 MiB | 20% used（6,292 KiB） | JFFS2 rw |
| `datainfo.json` | 1,517 B | 存在 | 插件数据 |
| `datainfo_backup.json` | 1,517 B | 存在 | 备份 |
| `owdpts/` | — | **启用** | `QdUUplugindEnable=1`，`OwdptsplugindEnable=1` |
| `owdpts/start.sh` | 561 B | 启用 | 启动 `bin/owdpts`，并挂接 ssh32 自启 |
| `owdpts/stop.sh` | 154 B | — | 停止 |
| `owdpts/bin/owdpts` | — | — | OWD PTS 主程序 |
| `owdpts/.dmac` | 12 B | — | 设备 MAC 绑定文件（未读取内容） |
| `owdpts.bak-20261212/` | — | 备份 | 升级前备份 |
| `ssh32/` | — | **启用** | B2b SSH 自启插件 |
| `ssh32/dropbear` | 191,020 B | 运行 | 32 位 dropbear |
| `ssh32/host_ed25519` | 83 B | 存在 | 主机私钥（未读取内容） |
| `ssh32/dbd/authorized_keys` | — | 存在 | 授权公钥（未读取内容） |
| `ssh32/start.sh` | 2,277 B | 启用 | 私有 devpts + key-only dropbear |
| `ssh32/start.sh.orig-20261212` | 1,917 B | 备份 | 原厂 start.sh |
| `ssh32/stop.sh` | 550 B | — | 停止 |
| `ssh32/vendor-owdpts-start.sh.orig` | 411 B | 备份 | 原厂 owdpts 启动脚本 |
| `uuplugin` | 3,264,816 B | 存在 | UU 加速器主程序 |
| `uu.conf` | 31 B | 存在 | UU 配置 |
| `ybb/` | 7 MiB | **禁用** | `YbbPlugindEnable=0`；含 `ybbplugin` 7,012,352 B；`ybbplugind` 守护进程仍在运行 |
| `owjdxb/` | — | 不存在 | `OwjdxbPlugindEnable=0`；`/etc/owjdxb` 仍有配置；`owjdxbplugind` 守护进程仍在运行 |

**B2b 自启状态（本次启动已生效）**：

- `QdUUplugindEnable=1`、`OwdptsplugindEnable=1`、`YbbPlugindEnable=0`、`OwjdxbPlugindEnable=0`。
- `/Plugin/owdpts/start.sh` 内含本地钩子：

  ```sh
  [ -x /Plugin/ssh32/start.sh ] && /Plugin/ssh32/start.sh >/dev/null 2>&1 &
  ```

- `ssh32/start.sh` 会挂载 devtmpfs/devpts，然后以 32 位 loader 启动：
  `/lib/ld-linux.so.3 --library-path /kmodule/lib /Plugin/ssh32/dropbear -r ... -p 192.168.5.1:22 -p 127.0.0.1:22 -s -P /var/run/dropbear.pid`
- 当前 `dropbear` 以 PID 900 运行（`ps` 显示为 `ld-linux.so.3`），监听 `192.168.5.1:22` 和 `127.0.0.1:22`，`-s` 表示禁用密码、仅公钥。
- 本次启动中 SSH 在线且 PID 900 启动较早，说明 owdpts→ssh32 钩子已生效；**未执行重启复测**（遵守红线），但已有 B2b 的 boot1/boot2 证据支持跨重启持久化。

### 4.6 `/etc` 与安全暴露面

| 项目 | 观察 |
|---|---|
| `/etc/fstab` | 只有 proc/sysfs/debugfs/tmpfs，无数据分区；数据分区由 `/etc/init.norm` 手动 mount |
| `/etc/inittab` | `::sysinit:/etc/rc`；`::respawn:/sbin/getty ttyAMA0 115200`；`::ctrlaltdel:/bin/umount -a -r` |
| `/etc/profile` | **不存在** |
| `/etc/resolv.conf` | 符号链接到 `/var/tmp/default_resolv.conf`；内容为 `wancid`/`IPMode` 占位，实际 DNS 由 dnsmasq/CSP 管理 |
| `/etc/init.d/servicecapability` | 工作模式配置：`workmode_controller_router=1`、`workmode_agent=1`、`workmode_router=1`，其余为 0 |
| `/etc/rc` | 挂载 tmpfs、`mount -a`、`phtest mdio write`、按 loadtype 进入 normal/debug |
| `/etc/init.norm` | 挂载 JFFS2、insmod、initwifi、xdpi、`pc&` |
| `/etc/passwd` | 只有 `root` 与 `nobody`（未读取口令） |
| `/etc/shadow` | 存在，权限 `rwxr-xr-x`（world-readable，安全风险；未读取内容） |
| 工厂私钥 | `cloudserver.key`、`idm_client.key`、`idm_server.key`、`coap_key` 均为 `rwxr-xr-x`（world-readable；未读取内容） |
| 证书 | `ca.crt`、`cloudserver.crt`、`coap_ca`、`coap_cert`、`idm_ca.crt`、`idm_client.crt`、`idm_server.crt` |
| TR-069 | `tr064_*`、`tr098_device.xml`、`tr181_device.xml`；CSP 管理 |
| DPI | `xDpi_SigLibSoft.tar.gz`（932,949 B）、`xDpi_SupportedSoft.txt`、`xDpi_AccelSupportedSoft.txt` |
| 升级 | `uu.tar`（1.4 MB）、`ybb.tar.gz`（2.7 MB）、`upgradetest`、`fw_flashing`、`boot_flashing` |
| 其他 | `autokernelconf`（117,752 B）、`autouserconf`（25,955 B）、`db_default_12/21/4/auto_cfg.xml` |

**安全结论**：

1. `telnetd` 监听 `0.0.0.0:23`，默认策略 ACCEPT；`srvdrop` 只从 `devwl`（WAN）丢弃 23，LAN 侧仍可访问。除非明确需要，应关闭 telnet。
2. `/etc` 下工厂私钥 world-readable；虽然根文件系统只读，但任何本地进程都可读取。这是原厂固件的既有风险。
3. BusyBox 1.17.2、iptables 1.4.13、iproute2 2012、OpenSSL 1.1.1c 均较旧；不要把这些版本当作安全边界。
4. SSH 是 key-only（`-s`），没有密码登录；但 `host_ed25519` 私钥和 `authorized_keys` 在 `/Plugin/ssh32`，权限分别为 600/700，属于本地可控范围。
5. `devmem2`、`phtest`、`sendcmd`、`setmac`、`fw_flashing` 等写能力工具存在；任何自动化脚本都应避免误用。

---

## 5. 接口映射与端口拓扑

### 5.1 物理口 / 逻辑口

| 接口 | 类型 | 归属 | 状态 | 速率/双工 | 说明 |
|---|---|---|---|---|---|
| `eth0` | 虚拟 ethernet | UNI0 / WAN | DOWN / NO-CARRIER | 1000M（CSP 配置） | 不在 `br0`；PROMISC |
| `eth1` | 虚拟 ethernet | UNI1 / LAN1 | UP | 1000M full | 唯一 link-up；`br0` 成员 |
| `eth2` | 虚拟 ethernet | UNI2 / LAN2 | DOWN | 1000M | `br0` 成员 |
| `br0` | bridge | LAN | UP | — | `192.168.5.1/24`，STP off |
| `sw` | 内部 | switch CPU port | UP | — | MAC `<MAC>`（已脱敏） |
| `pon` | 内部 | PON | UP | — | SoC PON 能力；本 SKU 未见 PON WAN 配置 |
| `oam` | 内部 | PON OAM | DOWN | — | — |
| `idm` | 内部 | IDM | UP | — | 智能组网 |
| `nbif0` | 内部 | Wi-Fi offload | UP | — | `physdev` 规则中的 `nbif+` |
| `wlan0` | Wi-Fi AP | 2.4G 主 | UP | — | `br0` 成员 |
| `wlan3` | Wi-Fi AP | 2.4G Mesh | UP | — | `br0` 成员；mesh |
| `wlan4` | Wi-Fi AP | 5G 主 | UP | — | `br0` 成员 |
| `wlan7` | Wi-Fi AP | 5G Mesh | UP | — | `br0` 成员；mesh |
| `apcli0` | station | 2.4G | DOWN | — | `4addr: on` |
| `apcli1` | station | 5G | DOWN | — | `4addr: on` |
| `ifb0/1` | IFB | ingress shaping | DOWN | — | `tc` 用 |
| `sit0` / `ip6tnl0` | tunnel | IPv6 | DOWN | — | 内核支持 |

**物理口结论**：按当前固件，**3 个 RJ45**：1×WAN + 2×LAN，全部 1000M。没有可用的 2.5G 口；RTL8226B 是 2.5G 能力 PHY，但 2500BASE-X PLL 未锁定，CSP 按 1G 配置。物理丝印（LAN1/LAN2/WAN）需拆机确认；软件顺序为 UNI0=WAN、UNI1=LAN1、UNI2=LAN2。

### 5.2 Wi-Fi 射频

| Radio | 频段 | 当前信道 | 带宽 | 接口 | 角色 |
|---|---|---|---|---|---|
| phy0 | 2.4 GHz | ch3（2422 MHz） | 40 MHz | `wlan0` | 主 AP |
| phy0 | 2.4 GHz | ch3 | 40 MHz | `wlan3` | Mesh AP |
| phy0 | 2.4 GHz | ch3 | 40 MHz | `apcli0` | station（down） |
| phy1 | 5 GHz | ch44（5220 MHz） | 160 MHz | `wlan4` | 主 AP |
| phy1 | 5 GHz | ch44 | 160 MHz | `wlan7` | Mesh AP |
| phy1 | 5 GHz | ch44 | 160 MHz | `apcli1` | station（down） |

- 5G 3T3R（`Configured 0x7`），2.4G 2T2R（`Configured 0x3`）；两个 radio 均报告 4 条可用链。
- 2.4G：HT40/HE40，EHT MCS map 为 20 MHz，HE 2SS；5G：EHT 20/40/80/160 MHz，3SS @ ≤80 MHz，160 MHz 下 MCS 8–11 未宣告。
- WPA3 套件：CCMP-128/256、GCMP-128/256、CMAC/GMAC-128/256。
- 无 6 GHz 频段；`max # scan SSIDs: 1`，扫描能力有限。
- 接口模式只有 IBSS/managed/AP，**无 monitor**；抓包应在 `br0`/`eth*`/`wlan*` 数据接口，不要期待 monitor mode。

### 5.3 桥与 VLAN

- `br0` 成员：`eth1`、`eth2`、`wlan0`、`wlan3`、`wlan4`、`wlan7`。
- STP 关闭；`br0` MAC 与 `eth*`、`wlan0` 相同；`wlan3`/`wlan4`/`wlan7` 使用派生地址（均已脱敏）。
- `iptables`/`ip6tables` 的 `physdev` 规则引用 `wlan1`、`wlan5`（当前不存在，应为访客 VAP 按需创建）；`devwl`/`devwlo` 是 WAN 方向 match。
- `vlanmark` match 存在，但当前没有 VLAN netdev；VLAN 功能未验证。

---

## 6. 温控、中断与性能特征

### 6.1 温度 / 风扇 / 调频

| 项目 | 结果 |
|---|---|
| `/sys/class/thermal` | 不存在 |
| `/sys/class/hwmon` | 不存在 |
| `/sys/class/leds` | 空目录（LED 由 `ledkey_m` 直接管理） |
| fan 节点 | 无 |
| PVT 设备 | `/sys/devices/platform/soc/10e70000.pvt`，driver `zx_pvt_sensor_cln22ulp`；只有 modalias/uevent，无 temp 属性 |
| 启动日志 | `zx_pvt_sensor_cln22ulp 10e70000.pvt: Enabled with temp 0x1a1`；`zx_thermal_init end` |
| 结论 | **用户态无法读取可靠温度**；`0x1a1` 是原始 ADC 值，缺少换算公式/校准，不能当作摄氏度 |

### 6.2 中断分布

| IRQ | 名称 | CPU0 | CPU1 | 说明 |
|---:|---|---:|---:|---|
| 3 | `arch_timer` | 94,677 | 94,677 | 双核均匀 |
| 14 | `uart-pl011` | 0 | 0 | 串口 |
| 17 | `zx-spifc` | 607,043 | 0 | SPI NAND，全部 CPU0 |
| 19 | `pon` | 0 | 0 | PON |
| 20 | `woe0_tx` | 1,769 | 0 | Wi-Fi offload TX |
| 21 | `woe0_rx` | 1,455 | 0 | Wi-Fi offload RX |
| 23 | `nppt` | 0 | 0 | NP 定时器 |
| 24 | `cpu` | 44,073 | 0 | CPU 控制，CPU0 |
| 25 | `idm` | 0 | 3,117 | IDM，CPU1 |
| 26 | `buf_rls` | 0 | 0 | buffer release |
| 28 | `PCIe PME, aerdrv, PCIe BW notif, mt7992-vec_data0` | 215,744 | 0 | **PCIe + Wi-Fi MSI 全部 CPU0** |
| IPI0 | Rescheduling | 5,008 | 109,765 | CPU1 被调度唤醒较多 |
| IPI1 | Function call | 42 | 0 | — |

**Softirq**：

| 类型 | CPU0 | CPU1 |
|---|---:|---:|
| NET_RX | **266,969** | 3,124 |
| NET_TX | 1 | 553 |
| TASKLET | 14,354 | 1 |
| TIMER | 94,631 | 62,971 |
| SCHED | 80,354 | 76,658 |
| RCU | 35,483 | 12,531 |

**分析**：

- `/proc/irq/28/smp_affinity=3`（允许 CPU0/1），但实际所有 PCIe/Wi-Fi MSI 都落在 CPU0；SPI NAND 也全在 CPU0。
- `NET_RX` 软中断 CPU0 是 CPU1 的 **85 倍**；Wi-Fi/PCIe 数据面集中在 CPU0。
- CPU1 主要处理 timer/IPI/IDM，负载较轻；这解释了 FFE/NPU offload 的重要性——若关闭 offload，单核软中断很容易成为瓶颈。
- 没有 RPS/RFS 配置证据；`/sys/class/net/*/queues` 未采集，但 MSI 只有 `vec_data0`，多队列可能性低。

### 6.3 FFE / NPU / WOE

| 项目 | 值 |
|---|---|
| FFE 版本 | 3.6.6 |
| 最大流表 | 40,000 |
| 当前流 | 0（采集时无 WAN 流量） |
| 高水位 | 37,500 |
| 超时 | 45,000 ms |
| NPU | enable=1，npuflowcnt=0，createfail=0，deletefail=0 |
| slowpath | 1,074,265 包 |
| 支持 | IPv4/IPv6 TCP/UDP/multicast、DS-Lite、layer 2/3；raw 计数存在，但 NPU cap 表未展开 |
| WOE | 2 个 band，TX buffer 2048 B × 8192，token ring，Wi-Fi offload |
| sehash | 16 MiB 会话哈希 |
| BMU | 15 MiB buffer |

> FFE 40k flows 与 conntrack 20k 不匹配：硬件可容纳更多流，但 conntrack 表只有 20k。对高连接数场景（P2P、大量 NAT）应关注 `nf_conntrack_count` 与 `dmesg` 的 `nf_conntrack: table full`。

### 6.4 内存运行态

| 指标 | 值 |
|---|---:|
| MemTotal | 422,640 KiB |
| MemFree | 58,260 KiB |
| MemAvailable | 262,552 KiB |
| Buffers | 136,532 KiB |
| Cached | 65,088 KiB |
| Slab | 55,044 KiB |
| SReclaimable | 23,608 KiB |
| SUnreclaim | 31,436 KiB |
| Committed_AS | 504,296 KiB |
| CommitLimit | 211,320 KiB |
| VmallocUsed | 59,256 KiB |
| Swap | 0 |
| loadavg | 3.53 / 1.90 / 1.03（采集时，非基准） |

- `Committed_AS > CommitLimit` 但 `overcommit_memory=0`，属于启发式 overcommit；短时高峰可接受，但不要长期跑大内存进程。
- `Buffers` 136 MB 主要是 JFFS2/块缓存；`MemAvailable` 262 MB，仍有足够余量。
- 无 swap；OOM 会直接杀进程。

---

## 7. 已拿全的信息 vs 用户态边界

### 7.1 已拿全（可直接用于工程决策）

- [x] SoC/CPU 型号、核心数、主频、OPP 表、无 cpufreq/cpuidle/thermal/hwmon。
- [x] 内核 crypto 实际注册驱动、优先级、自检结果、无 ARMv8 CE（`*-ce` 0 注册 + `AT_HWCAP2=0x10` 仅 CRC32 + `cpuinfo` 三重确认）、内核 `poly1305` 缺失。
- [x] 32 位用户态 ABI（glibc 2.26）与 64 位静态 ELF 可原生运行的兼容边界。
- [x] PCIe root port/endpoint、Gen3 x2、MT7992 Wi-Fi 7 能力、5G 3T3R / 2.4G 2T2R、EHT MCS、WPA3/SAE 套件。
- [x] 以太网口数量/角色/速率：3 口全千兆，UNI0=WAN，UNI1/2=LAN；无可用 2.5G 口。
- [x] NAND 颗粒厂商/容量/几何、MTD 全部偏移/大小、坏块 0、ECC 统计缺失、JFFS2 CRC 异常。
- [x] A/B 双槽地址、当前/备份槽、版本头、maxversionum=3、loadtype=3。
- [x] 文件系统/挂载/占用、`/Plugin` 前后 df 证明。
- [x] 内核版本/cmdline/modules/文件系统支持。
- [x] IPv4/IPv6 netfilter 表、target、match、链结构、NAT66 能力、策略路由。
- [x] sysctl：转发、rp_filter、conntrack、TCP 拥塞、rmem/wmem、内存参数。
- [x] CSP `/proc/zte` 树、FFE/NPU/QoS 接口、A/B 版本信息。
- [x] 用户态版本、工具缺口、32 位 ABI、启动链。
- [x] 进程/端口/Unix socket/服务全景；B2b 自启状态。
- [x] `/Plugin` 布局、各插件启用状态、SSH key-only 运行状态。
- [x] 中断分布、IRQ affinity、软中断、FFE/NPU/WOE 资源。
- [x] 只读采集证明：`/Plugin` 6292 KiB → 6292 KiB。

### 7.2 物理硬件/闭源内核限制导致的边界

| 边界 | 原因 | 影响 |
|---|---|---|
| U-Boot 源码/配置/环境变量 | 闭源 bootloader；只读用户态无法读 U-Boot 环境 | 无法确定启动顺序、恢复模式、secure boot、eFuse 策略 |
| 安全启动/eFuse 内容 | 需要 JTAG/拆机/厂商工具 | 无法验证签名链、MAC/SN 烧录位置 |
| DDR 精确料号/时序 | boardtype 只给 Winbond/512M；无 SPD | 不能做内存时序/超频分析 |
| NAND 精确料号 | dmesg 只给 Foresee/128MiB/ID CD 71 71 | 不能确认具体 die/ECC 方案；只能按 128MiB/2KiB page 处理 |
| PCB 丝印/天线/FEM | 需拆机 | 无法确认 LAN1/LAN2/WAN 物理标签、天线增益、FEM 型号 |
| Wi-Fi 校准/射频功率 | caldata 在 `/wlan/caldata`，但未解析 | 无法做射频合规/功率分析 |
| FFE/NPU/switch 固件内部 | 闭源 `.ko`/硬件 | 只能通过 `/proc/zte` 和 `switchtst` 观察，不能改算法 |
| Wi-Fi 固件源码 | 只有 bin | 不能修改 FW 行为；只能换版本 |
| PVT 温度换算 | 无 sysfs、无校准公式 | 只能读原始 `0x1a1`，不能给摄氏度 |
| 2.5G 链路验证 | 本机无 2.5G link partner，且 PLL 失败 | 不能证明 RTL8226B 的 2500M 模式可用；按当前固件只能认定 1G |
| IPv4 转发/NAT 真实行为 | WAN 未连接，CSP 未下发规则 | 不能测公网 NAT/端口映射/UPnP 实际效果 |
| A/B 回滚 | 未重启/未写 flash | 不能实测 bootloader 回滚；只能读版本头 |
| Telnet/HTTP 认证 | 未尝试登录/爆破 | 不能评估口令强度/漏洞；只确认端口开放 |
| 用户态 crypto 性能 | 未跑 benchmark（避免负载/风险） | 只能推断 OpenSSL 走软件 AES，未量化吞吐 |

---

## 8. 工程建议

1. **不要按 2.5G 平台设计**：本机是 SR7100 基础版，3×1G。若项目需要 2.5G，应确认硬件是否为 Pro+（SR7110，2×2.5G+2×1G），或更换设备；不要依赖 RTL8226B 的存在。
2. **二进制构建策略（静态 64 位 vs 32 位）**：原厂用户态为 32 位 ARM（glibc 2.26），**动态链接的 aarch64 无法执行**；但内核为 aarch64，**完全静态链接的 64 位 aarch64 ELF（如 Go 静态二进制）可原生运行**（已实机验证）；若需动态链接或极小体积 C 工具则用 32 位 ARM 匹配 glibc 2.26。
3. **密码算法与无 AES-CE 约束**：ZX279133 无 ARMv8 Crypto Extensions（仅 NEON + CRC32），内核与用户态均无硬件 AES-CE。内核态缺 `poly1305`（不适合跑内核态 ChaCha20 IPsec/WG）；但用户态代理自带密码库，在无 AES-CE 有 NEON 的 A53 上应实测对比 ChaCha20-Poly1305 与 AES-GCM，避免盲目假设有硬件 AES 加速。
4. **IPv6 可做完整策略**：`ip6tables` 支持 REDIRECT/MARK/CONNMARK/mac/physdev/appid/urlfilter6/psd6；NAT66 表存在但 `nat66_post` 为空，启用前先确认 CSP 不会覆盖。
5. **关注 conntrack 20k 上限**：FFE 可 40k flows，但 conntrack 只有 20k；高连接场景监控 `nf_conntrack_count`，必要时评估调大（需写 sysctl，当前只读未改）。
6. **NAND 健康**：坏块 0，但有 1 处 JFFS2 CRC 错误；避免频繁写 `/Plugin`，定期备份 `/usercfg`、`/defcfg`、`/wlan`、`/Plugin`。
7. **安全加固**：关闭 telnetd（23），限制 httpd 8085/8086，审计 `/etc` world-readable 私钥；SSH 保持 key-only。
8. **性能**：Wi-Fi/PCIe 中断全在 CPU0，NET_RX 软中断 CPU0 占主导；不要关闭 FFE/NPU offload；如需高吞吐，评估 IRQ affinity/RPS（需写 `/proc`，当前未改）。
9. **脚本兼容**：不要用 `head/tail/sort/uniq/sysctl/ethtool`；用 `sed -n`、`awk`、`/proc/sys`、`/proc/capability/ethernetmac`。`netstat` 无 `-p`，端口到 PID 用 `/proc/*/fd`。
10. **温度不可读**：不要假设有 `/sys/class/thermal`；如需温度，需厂商工具/内核改动，或从 PVT 原始值做校准（当前无公式）。

---

## 9. 附录：关键原始值与命令

### 9.1 采集命令（全部只读）

```sh
cat /proc/cpuinfo
cat /proc/crypto
cat /proc/interrupts
cat /proc/softirqs
cat /proc/mtd
cat /proc/mounts
cat /proc/filesystems
cat /proc/modules
cat /proc/cmdline
cat /proc/version
cat /proc/capability/boardtype
cat /proc/capability/portinfo
cat /proc/capability/ethernetmac
cat /proc/zte/verinfo/versionstates
cat /proc/zte/sys/ffe/ffeinfo
dmesg
ip -o link show
ip -o addr show
ip rule show
ip route show table all
brctl show
iw dev
iw phy
iptables -t filter -S
iptables -t nat -S
iptables -t mangle -S
ip6tables -t filter -S
ip6tables -t nat -S
ip6tables -t mangle -S
df -k
netstat -lnt
netstat -lnu
netstat -lnx
ps
```

### 9.2 关键原始值索引

| 值 | 位置 |
|---|---|
| `Hardware: ZTE ZX279133` | `/proc/cpuinfo` |
| `Features: fp asimd evtstrm crc32 cpuid` | `/proc/cpuinfo` |
| `aes-arm64 priority 200 selftest passed`（无 `aes-ce`） | `/proc/crypto` |
| `sha256-arm64-neon priority 150`（无 `sha256-ce`） | `/proc/crypto` |
| `ghash-neon priority 150`（无 `ghash-ce`） | `/proc/crypto` |
| `AT_HWCAP=0x0037b0d6`, `AT_HWCAP2=0x00000010`（32 位，仅 CRC32） | `/proc/self/auxv` |
| `pcie 8 GT/s x2` | `/sys/bus/pci/devices/*/current_link_speed,width` |
| `14c3:7992` | `/sys/bus/pci/devices/0000:01:00.0` |
| `sw_uni_count=3`, `sw_wan_port=0` | dmesg switch init |
| `com pll lock failed` | dmesg 2.5G SerDes |
| `eth0/1/2 1000Mbps` | `/proc/capability/ethernetmac` |
| `bad_blocks=0` | `/sys/class/mtd/mtd*/bad_blocks` |
| `Foresee SPI NAND 128 MiB` | dmesg |
| `curverheader_lowstart=0x800000` | `/proc/zte/verinfo/versionstates` |
| `backverphyaddr=0x03680000` | `/proc/zte/verinfo/versionstates` |
| `maxversionum=0x3` | `/proc/zte/verinfo/versionstates` |
| `softVersion=V1.0.0.3B7.8000` | `/proc/zte/verinfo/softVersion` |
| `CSP_VERSION=V4.0.00` | `/proc/zte/verinfo/cspversion` |
| `QdUUplugindEnable=1`, `OwdptsplugindEnable=1` | CSP DB（B2b 证据） |
| `df /Plugin 6292 KiB` | 采集前后一致 |

### 9.3 文档维护

- 本文件是**权威结构化档案**，可入库；原始采集在 `work/`，已被 `.gitignore` 排除。
- 若后续做写操作（升级、改配置、重启），应重新采集 `versionstates`、`df -k /Plugin`、`iptables-save`、`ip rule`、`iw dev`，并更新本文件。
- 任何新采集都必须继续脱敏 MAC/SN/LOID/PIN/PSK/公网 IP/私钥。

---

## 10. `V1.0.0.4B8.8000` 升级后实机差分摘要

> 本节只补录 2026-12-12 真机升级后的变化；§1–§9 的 3B7 全量基线不覆盖、不改写。所有值来自只读采集；动态值标注采样口径。

| 维度 | 3B7 基线（§1–§9） | 4B8.8000 实机 |
| --- | --- | --- |
| 固件 / A/B | 当前槽 3（`V1.0.0.3B7.8000`） | `softVersion=V1.0.0.4B8.8000`、`othersoftVersion=V1.0.0.3B7.8000`；当前槽 4、备份槽 3，`IsBad=0/0`、`maxversionum=4` |
| `/Plugin` 用量 | 6,292 KiB used / 24,428 KiB available（约 23.9 MiB） | **8,136 KiB used / 22,584 KiB available（约 22.1 MiB）**；`/Plugin` 与 `ssh32/` 在本次 OTA 后完整保留 |
| 内存 | `MemAvailable=262,552 KiB`（档案记录约 262 MiB） | 带载稳态约 **249.1 MiB**（采样 255,108 KiB，health_check 249.5–249.7 MiB）；无 swap、0 OOM；`nativeC` cgroup 10.1 MiB（峰值 10.7 MiB） |
| 插件守护 | `owdplugind` / `uuplugind` / `ybbplugind` / `owjdxbplugind` | 旧 plugind 已删除；LXC `nativeC` 开机 `RUNNING`，`pluginmgr` / `lxcmgr` / `dlspeedplugind` / `lxc-start` 运行 |
| 插件 DB | 工具按 `DEV.PluginInfo` / `DEV.LXCInfo1` 查询 | 真实表名为 **`PluginInfo` / `LXCInfo`**；`DEV.PluginInfo1/2`、`DEV.LXCInfo1` 只是 ViewName；`PluginInfo` 2 行（`uu`、`wanchen`），`PluginInfo.PID` 均为 0 但进程在跑 |
| 持久化落点 | 旧 `/Plugin/owdpts` + `QDCfg` 配置门 | `/Plugin/apps` 是 `nativeC` 的 overlay upperdir（`/apps -> /Plugin`）；`wanchen` 的 `StartCMD=/bin/sh /apps/apps/wanchen/start.sh` 在**宿主 mnt ns** 拉起 `owdpts`；`uu` 留在容器 mnt ns |
| 自启 / SSH | B2 + B2b 在 3B7 上 2/2 PASS | 旧 `/Plugin/owdpts/start.sh` 的 ssh32 hook 仍在但无执行者；4B8 重启后 SSH 22 不会自动出现，需重新接管 |
| 转发 | `ip_forward=0` 曾被解释为 WAN 未连接 | **有网带载仍 `ip_forward=0`**；FFE `curr=1095`、`npuflowcnt=929`、`overflow_cnt=0`，conntrack 5.3%–6.6%；转发由 FFE/NPU 接管 |
| NAT | 能力表含 `FULLCONENAT` | 实际 WAN NAT 使用 ZTE **`FULLCONENAT`**（非 `MASQUERADE`）；`dmz` 为空；唯一 `pm_export` 为 `23550 -> <LAN-CLIENT>:23550` |
| 策略路由 | `pref 100` / `table 1000` / `fwmark 0x00100000` 空闲 | 真实 PPPoE + IPv6 下仍 **100% 空闲无冲突**；`PolicyRoute` / `lanbindwan` / `acl_prerouting` 为空链但每包经过（2 秒约 38,650 包） |
| Wi-Fi 7 | MT7992、双频 EHT；无 6 GHz | EHT 已实证；**无 MLO、无 6 GHz**；5G 3T3R / 2.4G 2T2R；HE 160 MHz 可用；EHT 160 MHz MCS 8–13 NSS 全 0，EHT 高 MCS 仅 ≤80 MHz |
| CPU / 中断 | `NET_RX` 软中断 CPU0 占主导 | 带载 2 秒 `NET_RX` 增量 **100% 在 CPU0**（CPU1 增量为 0）；`mt7992` 751/s、`woe0_tx` 222/s |
| 端口 | 80/443/8085/8086/23/7777/23002/14554/16363 | 新增/首次记录 **23011 `fttr_m`**、**52869 `upnpd`**、loopback **38265/57681 `uuplugin`**；`INPUT -i br0 ... 16363 ACCEPT`；`8085/8086` 仍未进 `srvdrop` |
| offload 观测 | 依赖 `/sys/class/net/*/features` / `ethtool` | 4B8 **无 `features`、无 `ethtool`、无 `/proc/config.gz`**；`mt_wifi offload_mode=0`；`wlan_debug_module` 运行态未加载；`net_gso_init [plat_132]` 仅证明代码编入 |
| 闪存 | 0 bad block；1 处 JFFS2 CRC（`0x01d21a90`） | 11 MTD 仍全 0 bad block；启动扫描 **3 处 read-time Data CRC notice**：`0x01d21a90`、`0x001b51bc`、`0x001ac108`，Node CRC=0 |
| 健康检查 | `tools/health_check.py` 3B7 分支 | 2026-12-12 校准版在 4B8 实测 **`PASS=5 WARN=3 FAIL=0 INFO=1, exit=0`**，零写入 `8136 → 8136 KiB`；50 项单测，3B7/4B8 双代实机 |

补充说明：

- 4B8 内核为 `Linux 5.4.196 #2 SMP Wed May 20 15:01:54 CST 2026 aarch64`；模块 ABI 仍为 `5.4.196`，但内核段已更新。
- `QDCfg` 四个旧插件开关全部为 0；`DLSPEEDPLUGIN.Enable=0` 但 `dlspeedplugind` 仍在运行，**DB 开关 ≠ 进程生命周期**。
- `CloudServer.ScheduledUpgrade=1` 仍把 02:00–05:00 窗口置为 armed（`AutoUpgrade=0`）；本轮未修改。
- 4B8 的 `/Plugin/apps` 在 JFFS2 上，写入会磨损闪存；`/Plugin` 只剩约 22.1 MiB，任何插件持久化前必须备份并保留 >15 MiB 余量。
- 本节为 4B8.8000 实机只读采样差分摘要，供硬件与运行时兼容性参考。

---

*End of DEVICE-PROFILE-SR7100.md*
