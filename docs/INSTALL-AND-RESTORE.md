# 安装与恢复指南（10 分钟开通 · 3 分钟复原原版）

> 面向 **普通社区用户**。全程 **不刷机、不拆机、不替换内核**，只使用原厂插件机制。
> 适用机型：**巡天 BE5100（ZXSLC SR7100）**，固件 **`V1.0.0.4B8.8000` 或更高**。
>
> 安全边界：所有改动只落在 `/Plugin`（可逆插件分区）与可回滚的 `PluginInfo` 数据库表。
> 极端情况下可通过原厂 Web 恢复冷备 `config.bin`，或物理 Reset 重置用户配置。

> **最简方式（推荐大多数用户）**：**Windows / macOS / Linux / Android** 四端用户均可直接使用可独立运行的跨平台工具箱 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）**（无需安装 Python，不装 ZTEPlus 面板也可单独冷备、开 Telnet、固化 SSH、关静默升级与还原原厂；桌面端自带独立窗口图形向导，Android 提供侧载 APK，**不含 iOS**；已内置 MIT Dropbear 2026.94 实现开箱离线 SSH 引导、内置冷备库管理与 Android SAF 另存导出——注意**桌面端**备份保存在独立用户数据目录、卸载不丢失，**Android 端**默认保存在应用内部沙箱、卸载 App 会清除，重要 `config.bin` 请通过应用内「导出」另存至下载目录或云盘——并可直接通过 Release `manifest.json` 验签拉取 `zteplus.xz` 与 `meow-rs.xz` 完成一站式安装/卸载/密码重置与两档原厂复原；路由器本体与 Windows 端 `ZTEPlus-Tool` 已实机验证，macOS / Linux / Android 已通过 CI 自动构建与核心单测，欢迎实机测试反馈），详见 [`companion/README.md`](../companion/README.md)。
>
> 下文保留 **Python 命令行全流程**（适合自动化脚本、CI 或无 GUI 环境的进阶排查）。

---

## 0. 开始之前（命令行方式）

### 0.1 你需要准备

| 项 | 要求 |
|---|---|
| 电脑 | Windows 10/11、macOS 或 Linux，已安装 **Python 3.10+**（CI 持续在 **Python 3.12** 验证） |
| Python | 仅标准库、**零 pip 依赖**（含纯 Python Ed25519 与 .cpk 打包/验签） |
| 网络 | 电脑连接路由器有线 LAN 口（推荐，重启不掉线）或直连路由器 Wi-Fi（有线/无线均可完成全流程） |
| 路由器 | BE5100，固件 `V1.0.0.4B8.8000+`，**已用原厂 Web 完成首次配置** |
| 密码 | 原厂 Web 管理密码（用于导出 `config.bin`） |
| 时间 | 开通约 10 分钟，恢复约 3 分钟 |

### 0.2 检查 Python

```bash
python --version        # 需要 Python 3.10+（CI 在 3.12 验证）
# Windows 也可以：
py -3 --version
```

> `zteplus_setup.py` **零第三方依赖**（Ed25519 用内置纯 Python 实现），
> 不需要 `pip install` 任何东西。

### 0.3 确认固件版本

浏览器打开 `http://192.168.5.1` → 系统信息，确认版本是 **`V1.0.0.4B8.8000`** 或更新。
`3B7` 旧固件**不受支持**，请先通过原厂 Web 升级。

---

## 1. 十分钟开通（`zteplus_setup.py install`）

> **正确顺序（全新设备）**：原厂 Web 导出 `config.bin` 并离线校验 → `gen-telnet-cfg` +
> 导入（获得一次性 Telnet 救援口）→ `bootstrap-ssh`（生成每用户密钥并验证）→
> **SSH 已可用后**再跑 `preflight` 与完整 `backup` → 最后 `install`。
> 不要在还没有 SSH 的情况下先跑 `preflight`/`backup.py`，它们需要已部署的 SSH 传输。

### 1.1 用原厂 Web 导出 stock 配置并离线校验（**第一步**）

浏览器打开 `http://192.168.5.1` → 系统 → 备份配置 → **下载**，把文件保存为
`backups/4b8-stock/config.bin`（先建目录）。然后在 PC 上离线校验容器：

```bash
python tools/zte_cfg.py backups/4b8-stock/config.bin
# 期望：byte_identical: True，并生成 config.bin.xml（含 Wi-Fi 明文，注意保管）
```

> 若目录中还有 `manifest.sha256`，可改用完整校验：
> `python tools/verify_backup.py --dir backups/4b8-stock --mode config-only`。
> 这一步不需要 SSH，也不需要连路由器。

### 1.2 一键开通 Telnet（免手工编辑 XML）

```bash
# 1) 生成含随机强口令的 config-telnet.bin
python tools/zteplus_setup.py gen-telnet-cfg \
  --config-bin backups/4b8-stock/config.bin \
  --out work/config-telnet.bin
```

输出会打印**一次性**的 Telnet 口令（请立即保存）。然后：

1. 原厂 Web → 系统 → 备份配置 → **恢复用户配置** → 选择 `work/config-telnet.bin`；
2. 等待路由器重启（约 1 分钟）。

> `gen-telnet-cfg` 会做**往返校验**：重新编码的容器解码后必须与修改后的 XML 完全一致，
> 否则拒绝输出，绝不会产出损坏的配置。

### 1.3 固化独立 SSH（每用户唯一密钥）

```bash
python tools/zteplus_setup.py bootstrap-ssh \
  --host 192.168.5.1 \
  --telnet-password '<上一步的口令>' \
  --key-out keys/zteplus_ed25519 \
  --lock-upgrade \
  --record backups/bootstrap-record.json
```

它做了这些事：

1. **现场生成一把全新的 Ed25519 密钥**（`ssh-keygen` 或内置实现），**绝不共用、绝不内置**；
2. 部署独立 `/Plugin/ssh32/`（真实 dropbear 运行时，含 `dbd/authorized_keys`）与
   `/Plugin/apps/ssh32/`（仅 PluginInfo 包装脚本），注册独立 `PluginInfo` 行（`StartMode=1`）；
3. 以 `$BUSYBOX tail -n 5` 查看启动日志，并**先验证 SSH 公钥登录成功**；
4. 只有探测成功后，才 `--lock-upgrade` 关闭 4 项静默升级开关（记录原始值，便于恢复）；
5. **默认关闭刚开启的明文 Telnet**（调试时可用 `--keep-telnet` 保留）。
   若 SSH 探测失败，Telnet 与已有 `/Plugin/ssh32` 保持不动，绝不会先关救援口。

> 之后所有操作都走 SSH 公钥，不再需要明文 Telnet。

### 1.4 SSH 已可用：preflight + 完整冷备

```bash
# 1) 只读体检（现在走 SSH）
python tools/zteplus_setup.py preflight \
  --host 192.168.5.1 --bind-addr 192.168.5.100 \
  --ssh-key keys/zteplus_ed25519 --ssh-user root

# 2) 完整备份（config.bin + /Plugin + device.json）+ 强制校验
python tools/backup.py --host 192.168.5.1 \
  --ssh-user root --ssh-key keys/zteplus_ed25519 \
  --label 4b8-stock-ssh
python tools/verify_backup.py --dir backups/4b8-stock-ssh --mode full
```

体检输出 `result: READY`、备份校验全绿后才能继续；`BLOCKED` 会列出失败项。

| 检查项 | 通过标准 |
|---|---|
| 固件 | `>= V1.0.0.4B8.8000` |
| `/Plugin` 空间 | 按**解压后的面板实际字节数**扣除后仍 `>= 2.5 MiB` |
| NAND 坏块 | `== 0` |
| 静默升级开关 | 4 项是否已关闭（未关会给出 WARN 与修复命令） |
| `pref 100` 预留 | 未被其他程序占用 |
| 插件引擎 | `PluginInfo` 表可读（读取失败会直接报错，不会误判为空表） |

> `--bind-addr` 指定有线网卡源地址，避免多网卡时走错接口（强烈推荐）。

### 1.5 安装 zteplus

```bash
python tools/zteplus_setup.py install \
  --host 192.168.5.1 \
  --bind-addr 192.168.5.100 \
  --ssh-key keys/zteplus_ed25519 \
  --daemon dist/zteplus.xz \
  --core meow-rs \
  --core-xz dist/meow-rs.xz \
  --panel deploy/poc-mihomo/zashboard-v3.30.0-dist-no-fonts.zip \
  --bootstrap-record backups/bootstrap-record.json \
  --trusted-cpk-key "$(cat keys/cpk_ed25519.b64)"
```

> `--trusted-cpk-key` 接收的是 **base64 原始 32 字节公钥值**（即 `cpk_ed25519.b64`
> 文件的内容），不是文件路径——设备侧 `config.json` 需要的就是这个字符串。
> `--bootstrap-record` 会把 SSH 归属、Telnet 与静默升级开关状态合并进
> `install-record.json`，恢复时不会把它们硬编码成“未修改”。

安装器默认从固定版本下载大陆 IP MRS 规则集并校验 SHA-256，再与其他文件一同上传。电脑离线时可传 `--china-ip-rules PATH` 使用该固定版本的本地文件；`--skip-china-ip-rules` 可完成离线安装，但未命中预设网站的目标会按直连处理。

流程（任一失败即中止）：

1. **冷备 + 强制校验**：`backups/<时间戳>-stock/`，`verify_backup.py --mode full` 必须全绿；
   `backup.py` 拒绝已存在的目标目录，安装器只创建父目录；
2. **精确空间预算**：解析本地待上传文件后，按实际 `zteplus.xz`、`<core>.xz`、解压后面板、规则、脚本字节数与 512 KiB 暂存余量核算峰值占用，扣除后不足 `2.5 MiB` 底线立即拒绝安装；
3. **上传 + SHA-256 校验**：`zteplus.xz`、`<core>.xz`、预 gzip 面板、`init.sh`、
   `zteplus-watchdog-cleanup.sh`、`rules/ads.txt` 起始规则和 `rules/china-ip.mrs`；所有脚本 `chmod 0755`；
4. **生成初始配置**：`/Plugin/zteplus/config/config.json`（默认 `meow-rs` + `hybrid`，
   **不动 `ip_forward=0`**，随机 HA token，`require_signature=true`，PCDN/通知默认值与 Go
   `config.Default()` 一致；仅 `--allow-unsigned-plugins` 开发标志会关闭签名强制）；
5. **注册独立 `PluginInfo` 行**（`Name=zteplus`、`StartMode=1`、`Enable=1`、`Status=2`），
   通过 `DB addr` 后立即重新读取并核对新增行号，**绝不修改原厂 `uu` / `wanchen` / 已有
   `ssh32` 行**；
6. **detached 启动并验证控制台**：`nohup /bin/sh .../start.sh </dev/null >/dev/null 2>&1 &`，
   随后轮询 `:9099/api/v1/ha/state`（`bypass` 模式仅要求控制台健康且 `proxy_mode == "bypass"`；`hybrid`/`tun_only`/`explicit` 代理模式继续要求代理核心运行且版本非空）；
7. **写 `install-record.json`**：记录每个创建路径、`PluginInfo` 行号与是否新建、SSH 原始状态、
   Telnet/升级开关是否被改、备份路径。

### 1.6 打开控制台

浏览器访问 **`http://192.168.5.1:9099/`**，按向导设置控制台口令即可。

#### 家庭分流与去广告

1. 在「代理分流」确认当前为「混合代理」。打开「节点订阅 → 添加订阅」，填写自己的 Clash / Mihomo HTTPS 直链，或导入含 `proxies` 的 YAML 文件。路由器需能直接下载该链接。订阅服务只提供网页或要求跳转时，可在电脑下载 YAML 后导入。
2. 预览节点数量，点「保存并应用」。升级用户若看到「启用智能分流」，先点它。新装默认启用。点「自动选点」后确认出口显示实际节点。手动选节点会固定出口并关闭自动切换。`DIRECT` 表示核心直连。
3. 在「设备」中让手机、电脑使用「智能分流 + 去广告」。终端的默认网关和 DNS 都应指向这台路由器。双网卡、手动 DNS 或浏览器自带的加密 DNS 可能绕过域名分流。更改后重新连接网络再试。
4. 在「分流方案」输入域名或网址预览规则，访问网站时可点「核对实际出口和 DNS 过滤」查看活动连接。点「调整策略与例外」可选智能分流、全局代理或仅指定网站；此外还支持管理 **3 套核心分流规则库 + 最多 16 套自定义 `.mrs` 规则集**（含 8 套常见场景预设，可独立指定出口或双跳代理链）。在默认 `meow-rs` 核心下，修改网站例外、DNS 或规则集通过**原地热重载 20–50 ms 即刻生效**，无需等待 90 秒重启（仅核心冷启动或切换驱动时走完整健康确认）。
5. 在「去广告」中支持最多 **16 个规则槽位**、**17 套实测内置预设**与 **3 套一键组合包**（极简零误杀 / 均衡推荐主力 / 强效高拦截 + 防钓鱼），基于 **80 万级去重域名零指针压缩引擎**（单列表下载上限 `8 MiB`，压缩闪存预算 `8 MiB`，支持全局定时自动刷新与撤销回退）。同时支持自定义 HTTPS 直链或本地文件导入，解析 uBlock Origin/AdGuard 域名规则与例外、hosts 与纯域名；网页元素隐藏、脚本和按路径过滤仍由浏览器扩展处理。
6. **去广告、DNS 优选与内网域名（Hosts）已与代理核心解耦**：即使在「原厂直连（`bypass`）」或「手动端口（`explicit`）」模式下，开启上述任一项仍会自动通过独立 `:1054` 真 IP 引擎为局域网提供解析与拦截服务，无需开启代理核心。
7. 遇到网站打不开，先在「去广告」一键暂停（常用 5 / 15 / 60 分钟，API 支持 `1..1440` 分钟）做对照，或在「DNS 查询日志」搜索该域名并一键加白；也可在「自定义名单」查看或删除手动规则（更换或移除过滤列表会保留手动名单）。

「全局代理」代理接管的外网连接，「仅指定网站」只代理例外中指定的网站。三种策略都优先应用网站例外，更具体的子域名优先。

「智能分流」按规则库与内置预设服务清单分流。完整安装会配置大陆 IP 规则集，国内与局域网地址直连，其余按策略路由至用户配置的出口节点。没有该规则集时保留旧行为，未命中的目标直连，面板会显示规则集未就绪。混合模式按设备接管 IPv4 TCP，IPv6 使用原厂网络。智能分流默认拒绝 QUIC 以便客户端回落到 TCP，其他 UDP 直连。[查看内置规则模板](../src/zteplus/internal/core/config.go)

「代理核心 → 维护工具」提供核心配置和重启。安装了 zashboard 时还可查看实时连接与日志。日常选点、网站规则和设备策略都可以在 zteplus 中完成。

「标为智能家居」便于集中筛选。只需过滤的设备可选「仅去广告」，需要原厂游戏加速的设备可选「纯净直连」。用「暂停上网」临时限制单台设备的外网访问，在「已暂停」里恢复。Wi-Fi、WAN 拨号、DHCP 和原厂游戏加速仍在原厂后台配置。

### 1.7 先试用 `--dry-run`

不确定会发生什么？先加 `--dry-run`：

```bash
python tools/zteplus_setup.py install --dry-run --core meow-rs --core-xz dist/meow-rs.xz
```

它会打印**完整文件计划**与**空间预算**，**不写任何远端文件**。

---

## 2. 日常维护

### 通过 SSH 巡检

通过已有 SSH 密钥登录路由器后，管理员或运维 Agent 可直接执行以下命令。每条命令返回 JSON，控制进程通过本机 Unix 套接字 `control/ctl.sock`（`0600`）处理请求。

```sh
/var/run/zteplus/bin/zteplus ctl doctor
/var/run/zteplus/bin/zteplus ctl metrics
/var/run/zteplus/bin/zteplus ctl proxy status
/var/run/zteplus/bin/zteplus ctl proxy test
```

`doctor` 检查核心和接管状态。`china_ip_rules_loaded` 是核心报告的大陆 IP 规则条数，零表示没有加载规则，缺少该字段表示未取得结果。`metrics` 返回最近 15 个样本。`ctl devices`、`ctl plugins`、`ctl adblock` 返回设备、插件和过滤汇总。

`proxy status` 和 `proxy test` 返回组内条目数 `nodes`、按名称识别的套餐提示数 `notices` 和候选节点数 `candidates`。在网页「代理分流 → 当前出口」点击节点名，选择「测全部节点」查看通过数量。`proxy test` 经当前节点发起 HTTPS 204 请求，首次失败会尝试备用站点并标记 `retried`。`delay_ms` 为零表示探测失败，直连时跳过测试。

`ctl doctor` 的 `proxy_feed` 和 `adblock_feed` 分别显示节点订阅和广告列表的刷新计划。`updated` 是当前使用的版本时间，`next_refresh` 是下一次计划刷新时间，均使用 UTC。出现 `failure_stage` 时，`restore` 表示恢复快照失败，`download` 表示下载失败，`validate` 表示校验失败，`apply` 表示应用失败。`ctl proxy status` 和 `ctl proxy test` 的 `feed` 也提供节点订阅诊断。

首次添加过滤列表可运行 `ctl adblock easylistchina` 或 `ctl adblock easyprivacy`。路由器通过 HTTPS 下载、解析并保存一份预设。重复选择相同预设会返回当前统计。已有其他来源或待确认的预览时，请从网页「去广告 → 过滤列表」完成操作。运行 `ctl adblock` 可查看 `feed` 来源统计和手动黑白名单数量。

`ctl proxy daily` 启用智能分流，`ctl proxy auto` 重新选点并开启自动切换，`ctl proxy direct` 固定为核心直连。需要整个网络恢复原厂直连时，在面板切换为「直连旁路」。

服务每 30 秒检查最近的资源样本、DNS 服务状态、订阅、核心与自动出口。30 秒平均 CPU 超过 85% 或可用内存持续低于 32 MiB 会触发告警。`doctor` 的 `alerts` 列出当前告警。自动选点通常每两分钟探测一次，首次失败约 15 秒后更换目标复测，连续两次失败才尝试备用节点。

### 2.1 切换/升级代理核心

```bash
# 升级（自动冷备旧核到 backups/core-history/，校验 SHA-256，有界轮询 /api/v1/ha/state 并在中途异常或健康/版本校验失败时自动回滚）
python tools/zteplus_setup.py upgrade-core --core meow-rs --new-xz dist/meow-rs-0.31.2.xz

# 回滚到上一版
python tools/zteplus_setup.py rollback-core --core meow-rs
```

| 核心 | 升级策略 | 原因 |
|---|---|---|
| `meow-rs` | **双份 tmpfs 预解压 + 原子切换** | `2 × 12.46 MiB` 可同时放进 64 MiB tmpfs |
| `mihomo-lite` | **先停后流式替换** | `2 × 33.25 MiB > 64 MiB`，物理不可行 |

### 2.2 安装 `.cpk` 插件（NAS 扩展）

```bash
# 1) 生成你自己的插件签名密钥（每个发布者唯一）
python tools/cpk_pack.py keygen --out-priv keys/cpk_ed25519 --out-pub keys/cpk_ed25519.b64

# 2) 打包并签名
python tools/cpk_pack.py pack \
  --manifest plugins/vpn-wireguard/manifest.json \
  --ui-schema plugins/vpn-wireguard/ui-schema.json \
  --binary build/wireguard-go \
  --out dist/vpn-wireguard-1.0.2.cpk \
  --sign-key keys/cpk_ed25519

# 3) 离线校验（含签名）
python tools/cpk_pack.py verify dist/vpn-wireguard-1.0.2.cpk \
  --pub-key keys/cpk_ed25519.b64 --require-signature
```

设备侧：把公钥填入 `config.json` 的 `auth.trusted_ed25519_keys`，
再在控制台「插件中心」上传 `.cpk`。插件安装会经过**五道门禁**：

> **重要（Tier-2 模板）**：仓库内 `plugins/` 下的 4 个目录（`vpn-wireguard`、
> `net-socat-relay`、`http-gateway`、`net-iperf3-diag`）目前只是 **`.cpk` 描述符模板**
> （`manifest.json` + `ui-schema.json` + README），**不包含可直接运行的二进制**。
> 必须先用目标架构的适配器/上游二进制（例如 `wireguard-go`、`socat`、`iperf3`）按 §2.2
> 的 `cpk_pack.py pack` 命令打包，才能安装；仓库不会分发这些第三方二进制。

| 门禁 | 检查 |
|---|---|
| **arch** | 固件满足 `firmware_min`；ELF64 **AArch64** 且 **`PT_INTERP` 数量 = 0**（纯静态） |
| **space** | 安装后 `/Plugin` 剩余 `>= 2.5 MiB` |
| **memory** | 已启用插件 `memory_mb` 之和 `<= 上限`（默认 **32 MiB**，最高 **64 MiB**） |
| **conflict** | 端口/依赖与原厂服务、已装插件无冲突 |
| **integrity** | `binary_sha256` 匹配、解压上限、可选 Ed25519 签名 |

> 详见 [`plugins/README.md`](../plugins/README.md)。

### 2.3 安全模式与紧急恢复

**自动行为**：代理核心首次异常退出 → **立即清空接管链、恢复原厂 DNS 与直连**，再尝试拉起；
120 秒内失败 ≥ 3 次 → **锁定安全模式**停止重试并推送告警。

**手动逃生**（按优先级）：

1. **控制台** `http://192.168.5.1:9099/` → 一键切换 `bypass` 模式；
2. **SSH 登录**后运行应急清链：
   ```sh
   /Plugin/apps/zteplus/zteplus-watchdog-cleanup.sh
   ```
3. **重启路由器**：所有接管规则在内存中，重启即归零，回到原厂直连；
4. **物理 Reset**：重置 `/usercfg` 用户配置（**注意**：不保证清空 `/Plugin`）。

> `.safe-mode` 逃生文件：在 `/Plugin/zteplus/` 下创建 `.safe-mode` 后重启，
> `zteplus` 会跳过接管、只保留管理面。

### 2.4 Web 控制台单文件自升级、配置快照与便携备份

1. **路由器内置配置快照（`/api/v1/system/snapshots`）**：在「系统与维护 → 状态与维护」提供 **5 槽位 / 512 KiB** 预算的本机快照，可锁定打底快照（如 `baseline`）防自动覆盖，支持变更对比预览、一键热恢复（槽位与预算允许时，恢复前自动写入滚动保护快照 **`auto-before-restore`**；若 5 个槽位均已锁定，则记录告警并仍尊重管理员的显式恢复确认）与 `.zteplus` 下载。
2. **可选口令便携配置备份（`/api/v1/system/backup`）**：留空口令导出明文 `ZTEP0`（`.zteplus`），填写任意长度口令则导出 `ZTEP1` 加密文件（取消原 10 字符限制），覆盖代理/DNS/去广告/设备/WOL/IPv6/SideStore 全部可移植业务配置（不含登录口令与令牌）。
3. **可控单文件自升级（绝不静默自动安装）**：
   - **在线检查或离线上传单文件 `zteplus.xz`**：官方发布包在解压二进制末尾内嵌 **80 字节 `ZTEPSIG1` Ed25519 签名尾标**，离线直接上传单个 `.xz` 即可自动完成 CRC32 流校验、AArch64 纯静态 ELF 校验、`/Plugin` 底线预算检查与 Ed25519 验签。
   - **1× 零拷贝硬链接备份与 35 秒只读试用**：应用更新时以同文件系统硬链接将旧版备份为 `zteplus.xz.prev`（备份阶段零额外闪存占用）并平滑重启。新版启动后进入 **35 秒集中式只读试用窗口**——期间所有变更类 API 返回 `HTTP 423 update_pending_readonly`，仅允许浏览状态、手动点「确认保留」或「立即回退」；若新版在 **60 秒**内（完整覆盖 35 秒自动确认窗口，消除空窗期）异常退出且尚未确认，`init.sh` 会自动还原旧版并重启；稳定运行满 35 秒且未进安全模式即自动确认。

### 2.5 使用 `zteplus-tool ctl` 与 MCP 远程诊断

除了通过 SSH 调用路由器本机 `zteplus ctl` 外，在控制台「系统与维护 → AI 与 MCP」开启局域网 MCP 开关并生成独立 AI Bearer 令牌后，可在电脑上使用 `ZTEPlus 工具箱` 或支持 Streamable HTTP MCP 的 AI 客户端进行远程只读诊断与可控调优（路由器提供 **29 个工具** = 18 只读 + 11 写，含 `config_backups_list` / `config_backup`（槽位与预算允许时恢复前自动建 `auto-before-restore` 滚动保护快照，5 槽全锁定时记录告警并继续尊重显式恢复确认）与 `config_push`（默认 `auto_backup=true`，保护快照创建失败时 fail-closed 中止且不改配置，多段下发中途失败时自动通过 `auto-before-push` 保护快照热回滚）；工具箱 `ZTEPlus-Tool mcp` 额外提供 **5 个本地工具**：`companion_backups_list`、`companion_inspect`、`companion_backup_stock`、`companion_install`、`companion_restore_stock`；详细接口见 [`docs/API-CONTRACT.md`](API-CONTRACT.md#15-ai-调试与-streamable-http-mcp) 与操作手册 [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md)）：

```bash
# 1) 保存路由器地址与 AI Bearer 令牌（或使用环境变量 ZTEPLUS_URL / ZTEPLUS_AI_TOKEN）
ZTEPlus-Tool ctl login --url http://192.168.5.1:9099 --token '<AI_BEARER_TOKEN>'

# 2) 常用只读诊断子命令（支持 --compact 输出单行 JSON）
ZTEPlus-Tool ctl status
ZTEPlus-Tool ctl doctor
ZTEPlus-Tool ctl dns-logs --domain example.com
ZTEPlus-Tool ctl probe example.com
ZTEPlus-Tool ctl capture --iface br0 --duration 5
ZTEPlus-Tool ctl call router_logs '{"source":"core","lines":80}'

# 3) 作为 stdio MCP 桥接挂载到仅支持 stdio 的本地客户端
ZTEPlus-Tool mcp
```

> AI 接口默认关闭且支持只读模式与逐工具禁用；管理密码、会话、AI/HA 令牌、自身升级与 `.cpk` 插件二进制永久不可被 AI 修改。

### 2.6 升级中兴官方固件（推荐流程与直接更新后处理）

固化 SSH 时关闭的 4 项静默升级开关仅屏蔽后台静默推送，**不影响你在原厂管理页（`192.168.5.1`）手动检测并升级官方固件**。

- **重要提醒**：计划升级中兴官方固件时，**切勿先点击「彻底还原原厂」**——彻底还原会移除 `/Plugin/ssh32`（SSH 固化），若新版本官方固件收紧了 Telnet 或配置校验，提前删掉 SSH 可能导致升级后无法重新接入。
- **推荐安全步骤**：
  1. 在 ZTEPlus 控制台「系统与维护 → 配置备份」先导出一份 `.zteplus` 便携配置；
  2. 在 `ZTEPlus 工具箱` 中执行 **「仅卸载面板（保留 SSH）」**（释放内存并确保固件下载 100% 走原厂直连，同时完整保留 `/Plugin/ssh32`）；
  3. 前往原厂后台 `192.168.5.1` 手动升级并等待路由器重启（A/B 双槽切换不会擦除独立的 `/Plugin` 分区）；
  4. 升级完成后打开 `ZTEPlus 工具箱` 体检，确认 SSH 存活、为**新固件重新导出校验一份 `config.bin` 冷备**、复核 4 项静默升级开关，再一键装回 ZTEPlus 并导入 `.zteplus` 配置。
- **如果已经在原厂界面或 App 里直接点了更新怎么办？**
  - 正常情况下无需紧张：`/Plugin` 与 `usercfg` 独立于固件槽位，升级后 SSH 与 ZTEPlus 通常会随新系统自启；若新固件存在不兼容导致 ZTEPlus 启动异常，`init.sh` 紧急清理会自动退出并恢复 100% 原厂直连，不会断网。
  - 若之前开启过 `v1.1` 的「AI 调整原厂设置」，固件号变化后系统会**自动锁定**高权限开关防止跨固件误写。
  - 升级完成后，打开 `ZTEPlus 工具箱` 连上路由器：确认体检正常、**补存一份当前新固件的 `config.bin` 备份**、检查静默升级开关是否被官方重置；如需继续使用 AI 调整原厂设置，在工具箱重新点一次「检查原厂备份并授权」即可。

---

## 3. 三分钟复原原版（`restore-stock`）

复原由 `install-record.json` **精确驱动**，默认**保留 SSH 与所有用户设置**。

### 3.1 标准卸载（推荐，保留 SSH 便于继续维护）

```bash
python tools/zteplus_setup.py restore-stock \
  --record backups/20261213-120000-stock/install-record.json \
  --tier standard
```

执行内容：

1. 停服 + 运行 `zteplus-watchdog-cleanup.sh`（清空全部 `ZTEPLUS_*` 接管链与 `ip rule pref 100`）；
2. 删除 `zteplus` 的 `PluginInfo` 行并 `DB save`；
3. 删除 `/Plugin/zteplus` 与 `/Plugin/apps/zteplus`；
4. 复跑 `health_check` 验明零残留。

**保留**：SSH（`/Plugin/ssh32`）、Wi-Fi/WAN 设置、原厂 `uu`/`wanchen` 插件。

### 3.2 完整回退原厂状态（`--tier full`）

```bash
python tools/zteplus_setup.py restore-stock \
  --record backups/20261213-120000-stock/install-record.json \
  --tier full --confirm-full-stock
```

在标准卸载基础上，**只**移除 `install-record.json` 记录为"本安装器创建"的项目：

* 若 `/Plugin/apps/ssh32` 由安装器创建 → 删除；
* 恢复 4 项静默升级开关的**原始值**；
* 关闭安装时新增的明文 Telnet —— **这是最后一步**（先保住救援入口，最后才撤离）。

> **不会**删除安装前就已存在的 SSH、不会覆盖安装后你新建的 Wi-Fi/WAN 设置。

### 3.3 可选：整包导回原厂 `config.bin`

仅在你**明确需要**回滚数据库设置时才用：

```bash
python tools/zteplus_setup.py restore-stock \
  --record backups/20261213-120000-stock/install-record.json \
  --tier full --confirm-full-stock --restore-config-bin
```

该步骤在执行结果中记录为 **`pending_manual`**（不会计入自动 `executed` 列表），并在终端显式输出手工操作指引与文件路径；实际导入请走原厂 Web：系统 → 备份配置 → 恢复用户配置 →
选择 `backups/<时间戳>-stock/config.bin`。**这会覆盖安装后新建的 Wi-Fi/WAN 设置**，
请确认后再执行。

### 3.4 复原后自检

```bash
python tools/health_check.py --live
python tools/verify_backup.py --dir backups/<时间戳>-stock --live
```

`health_check.py` 应回到 `FAIL=0`，且 `ZTEPLUS_*` 规则零残留。

---

## 4. 故障排查

| 现象 | 原因 | 处理 |
|---|---|---|
| `preflight` 报固件过旧 | 固件 `3B7` 或更低 | 原厂 Web 升级到 `4B8.8000+` |
| `preflight` 报空间不足 | `/Plugin` 剩余 < 2.5 MiB + 目标负载 | 先 `restore-stock`，或改选 `meow-rs` |
| `bootstrap-ssh` 提示 SSH 探测失败 | 密钥未生效 / 22 端口被占 | 加 `--allow-unverified` 保留部署，再用 Telnet 检查 |
| Telnet 连不上 | 配置未导入 / 未重启 | 重新导入 `config-telnet.bin` 并重启 |
| 控制台打不开 | 服务未起 / 端口冲突 | SSH 运行 `zteplus-watchdog-cleanup.sh`，检查 `:9099` |
| 全屋断网 | 代理核心崩溃 | 自动秒退直连；或手动切 `bypass` / 重启 |
| `.cpk` 安装被拒 | 未签名 / 非静态 ELF / 端口冲突 | 看 `409 install_rejected` 的门禁名，用 `cpk_pack verify` 定位 |
| 升级核心后起不来 | 新核不兼容 / 校验失败 | `rollback-core --core <名字>` 回滚 |

---

## 5. 常见问题（FAQ）

**Q：会失去保修吗？**
A：Phase 1 不刷写引导、内核、射频校准或只读根分区，只改 `/Plugin` 与可逆数据库表。
保修口径以厂商政策为准；本工具不承诺"零风险"，但把变砖风险压到最低。

**Q：会破坏原厂 UU / 玩辰加速吗？**
A：不会。`zteplus` 使用独立 `PluginInfo` 行与独立目录，绝不修改 `uu`/`wanchen` 行；
`vendor-orch` 还会主动避让 `uuplugin` 的 `14554/16363` 端口。

**Q：需要公网 IP 吗？**
A：不需要。全屋代理走 `hybrid` 模式（保持原厂 `ip_forward=0`）。
远程回家需要 **公网 IPv6**（大多数家庭宽带已有），或用 `vpn-wireguard` 插件。

**Q：能恢复到我安装前的状态吗？**
A：能。`restore-stock --tier standard` 默认保留 SSH 与所有设置；
`--tier full` 按安装记录精确撤销。原厂 `config.bin` 冷备始终保留在 `backups/`。

**Q：为什么默认关闭 Telnet？**
A：明文 Telnet 是安全风险。`bootstrap-ssh` 默认在验证 SSH 可用后立即关闭它；
调试时可加 `--keep-telnet`，但**不要长期开启**。

**Q：`meow-rs` 和 `mihomo-lite` 选哪个？**
A：默认 `meow-rs`（MIT、`4.85 MiB xz`、`12.88 MiB` RSS、1970 冷启动通过）。
`mihomo-lite` 作为兼容备选，空间更紧张（`8.17 MiB xz`）且需要先校时。

---

## 6. 相关文档

| 文档 | 内容 |
|---|---|
| [`docs/ARCHITECTURE-DESIGN.md`](ARCHITECTURE-DESIGN.md) | 总体架构、五道防线、§4.0 一键开通/复原 |
| [`docs/PLUGIN-DESIGN.md`](PLUGIN-DESIGN.md) | `.cpk` 插件体系与 NAS 预留清单 |
| [`plugins/README.md`](../plugins/README.md) | 插件打包、五道门禁、Ed25519 签名 |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | 第三方许可证与可复现构建 |
| [`docs/API-CONTRACT.md`](API-CONTRACT.md) | 控制台 HTTP API 契约 |
| [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) | 机型 / 固件兼容性 |
