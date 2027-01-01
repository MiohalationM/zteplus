# 安装与恢复指南

> 面向 **普通社区用户**。全程 **不刷机、不拆机、不替换内核**，只使用原厂插件机制。
> 适用机型：覆盖 **12 款**已登记中兴原厂机型（含 BE7200 Max / BE7200 Pro+ / BE6800 Pro+ / 星云 MAX / BE5100 Pro+ / BE5100 / BE3600 Pro 完整版，AX5400 Pro+ / AX3000 Pro+ / AX3000 Lite Beta，以及 AX3000T / AX1500 基础工具箱），完整列表与最低固件见 [`兼容性矩阵`](COMPATIBILITY.md)。
>
> **问天 BE7200 Max（`SR7420`）** 请使用 **`v2.0.1` 及以上**内置 `sr7420` 档案的工具箱（`v2.0.0` 工具箱不含此档案），安装前请核对[实测版本与验收范围](devices/SR7420.md)。
>
> **发行说明与版本记录**：详见 [`docs/versions/README.md`](versions/README.md)。
>
> **遇到问题？** 请先查阅[`常见问题解答（FAQ）`](FAQ.md)，仍未解决请按[`提问与问题反馈指南`](REPORT.md)提交；使用前请确认同意[`免责声明`](DISCLAIMER.md)。
>
> **合规与定位声明**：
> 1. **非官方社区项目**：本项目为非中兴通讯（ZTE）官方的独立开源社区项目（GPL-3.0）。
> 2. **自有零售设备与管理员鉴权**：仅限用户合法拥有的自有零售路由器，所有配置导出/导入、SSH 开通、安装与恢复均由用户在局域网本机主动提供原厂管理员密码完成，绝不做免密未授权利用。
> 3. **纯净分发**：不分发原厂固件镜像、闭源二进制或第三方转发核心，不挂返利链接。
> 4. **门户与验签锚点**：静态门户域名 `zteplus.org` 仅提供文档、机型查询与下载引导；路由器自更新清单与 Ed25519 验签锚定 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases)。
> 5. **功能范围**：DNS 过滤定位为「全屋加密 DNS（DoT/DoH）与本地隐私/恶意/追踪域名通用过滤」，配合设备管控、家庭实用工具（WOL / SideStore / IPv6 / Home Assistant / 安全守卫）、原生 MCP 排障与原厂硬件调优。
> 6. **免责说明**：本项目按 GPL-3.0「**按现状（AS IS）**」免费开源提供，不作明示或默示担保；操作前请先完成原厂 `config.bin` 冷备并记好宽带与 Wi-Fi 信息，日常使用与实机测试风险由机主自行承担，作者与贡献者不对设备异常、数据或网络损失承担责任。
>
> 安全边界：所有改动只落在可逆扩展分区（`/Plugin` 或 Lite 机型 `/status/zteplus-lite`）与可回滚配置表（`PluginInfo` / `QDCfg` / `owdpts`），严格守住剩余空间 `≥ 2.5 MiB`（`2,621,440 B`）底线。

---

## 1. 统一安装与维护入口：`ZTEPlus 工具箱`（`ZTEPlus-Tool`）

所有安装、开启 Telnet、固化永久公钥 SSH、关闭 4 项静默升级、原地升级、重置面板密码与两档原厂复原操作，均已统一收敛至跨平台工具箱 **`ZTEPlus-Tool`**（详见 [`companion/README.md`](../companion/README.md)）：

| 平台 | 文件 | 说明 |
| :--- | :--- | :--- |
| **Android** | `ZTEPlus-Tool-android-arm64.apk` | Android 8.0+（`arm64-v8a`），连路由器 Wi-Fi 直接运行；冷备保存在沙箱内，完成后请点击 **「导出」** 另存 |
| **iOS** | `ZTEPlus-Tool-ios-arm64.ipa` | iOS 16.0+（`arm64` 未签名 IPA），使用 SideStore / AltStore / TrollStore 自签安装并允许「本地网络」权限；操作期间保持前台亮屏，完成后请点击 **「导出」** 另存 |
| **Windows** | `ZTEPlus-Tool-windows-amd64.exe` | Windows 10 (1607+) / 11 单文件绿色版；首次 SmartScreen 选「更多信息 → 仍要运行」 |
| **macOS** | `ZTEPlus-Tool-darwin-{arm64,amd64}.zip` | macOS 12+；**社区版未经 Apple 公证**，运行前请对照 `SHA256SUMS.txt` 执行 `shasum -a 256` 校验，解压后在「系统设置 → 隐私与安全性」单独点击 **仍要打开**（无需对目录递归清除属性） |
| **Linux** | `ZTEPlus-Tool-linux-{amd64,arm64}` | 静态二进制，`chmod +x` 后运行（无头环境可使用 `--cli`） |

> `ZTEPlus-Tool` 内嵌 3 套平台适配的 **Dropbear 2026.94（MIT-style）** 运行时，其中 `dropbear-arm64.xz` 与 `dropbear-arm5.xz` 静态链接 **`musl libc`（MIT）**，许可证全文随发布归档提供于 `docs/licenses/dropbear-LICENSE.txt` 与 `docs/licenses/LICENSE-musl-MIT.txt`。
>
> 原 Python 安装脚本（`zteplus_setup.py`）已退役，避免与 `ZTEPlus-Tool` 并行维护两套写入门禁。

### 1.1 标准开通步骤（约 3～5 分钟）

1. **校验下载产物**（推荐）：对照 Release 页面 `SHA256SUMS.txt` 校验下载的 `ZTEPlus-Tool` 压缩包或可执行文件（`sha256sum -c SHA256SUMS.txt` 或 macOS `shasum -a 256`）。
2. **连接并自动体检冷备**：手机或电脑直连路由器 Wi-Fi（或有线 LAN 口），启动 `ZTEPlus-Tool`，确认网关地址（默认 `192.168.5.1`）并输入原厂管理密码。工具箱先完成机型与固件核验，并导出、往返校验原厂 `config.bin`。
3. **二选一执行**：
   - **一键安装 ZTEPlus 全套（推荐）**：冷备 → 开启临时 Telnet（路由器重启约 1 分钟，请勿断电）→ 部署每用户新建 Ed25519 公钥 SSH（先验通 SSH 再关 Telnet）→ 关闭 4 项静默升级开关 → 安装并启动 `:9099` 控制台。
   - **仅开启 SSH（不装面板）**：只完成冷备、永久公钥 SSH 与关闭静默升级。
4. **访问控制台**：浏览器打开 **`http://192.168.5.1:9099`**，首次访问请新建一个 **ZTEPlus 面板密码**（独立于路由器原厂密码，不会修改原厂后台与 Wi-Fi 密码），设置完成后即可使用。

> **AP / 桥接模式**下请使用主路由分配的管理地址。问天 BE7200 Max（SR7420）有[冷启动失联报告及排查说明](devices/SR7420.md#ap--桥接模式的冷启动风险)。只需远程管理时可选「仅开启 SSH（不装面板）」。
>
> 使用 `PluginInfo` 自启的机型安装面板时，若主路由表内所有可用 IPv4 默认路由都经 `br0` 网关，工具箱会提示核对工作模式，新建或重置配置默认关闭去广告。保留配置修复会沿用原设置。仅凭路由表无法识别所有 AP，尤其是安装后才切换工作模式的设备，请按下方组网说明核对 DNS。

> **在线清单验签说明**：`ZTEPlus-Tool` 会校验 `manifest.json` 内联的 `manifest_signature`（`ZTEPLUS-MANIFEST-V1`），在存在 V2 扩展字段时同步强制核验内联 `manifest_signature_v2`（`ZTEPLUS-MANIFEST-V2`）；独立的 `manifest.json.sig` 文件仅用于外部人工核验，`ZTEPlus-Tool` 不读取该独立文件。
>
> **巡天 BE3600 Pro（`SR7011`）与原厂网易 UU 共存提示**：该机型通过原厂 `uuplugind`（仅路由模式生效，AP/桥接模式跳过自启）与 `/Plugin/uuplugin` 拉起服务。若路由器已安装原厂网易 UU 加速器，`ZTEPlus-Tool` 默认只读保护不覆盖；可在工具箱开启 **「与原厂 UU 加速器链式共存（Beta）」**（CLI `--chain-stock-uu`），原子备份原厂 UU 文件并链式拉起 SSH / ZTEPlus 与原厂 UU，彻底还原时自动恢复原厂 UU 文件，详见 [`docs/devices/SR7011.md`](devices/SR7011.md)。

---

## 2. Python 离线核验与只读巡检工具（`tools/`）

`tools/` 目录已收敛为 **零 `pip` 依赖的 Python 3.10+ 离线核验与只读巡检脚本**（详见 [`tools/README.md`](../tools/README.md)）：

```bash
# 1) 离线查看全部已登记机型并解码/往返校验原厂 config.bin
python3 tools/zte_cfg.py --list-profiles
python3 tools/zte_cfg.py backups/stock/config.bin

# 2) 只读冷备 / 完整性校验 / 暴露面体检（需已有 SSH 入口）
python3 tools/backup.py --host 192.168.5.1 --ssh-user root --ssh-key keys/zteplus_ed25519 --label baseline
python3 tools/verify_backup.py --dir backups/baseline --live
python3 tools/health_check.py --live

# 3) 离线验证 Go / Python RPKG v1 双端打包与验签互通（不访问路由器）
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -p 'test_rpkg_interop.py' -v
```

该检查使用临时合成测试身份，退出时自动清理。插件下载、手动导入、配置和停用步骤见[插件 Beta 使用与验收](PLUGIN-BETA.md)与[插件目录说明](../plugins/README.md)。

---

## 3. 日常维护

### 3.1 控制台快照、便携备份与单文件自升级

1. **路由器内置配置快照（`/api/v1/system/snapshots`）**：按硬件档位提供滚动槽位（支持锁定 `baseline` 防自动覆盖、对比预览与热恢复）。
2. **可选口令便携配置备份（`/api/v1/system/backup`）**：留空导出明文 `ZTEP0`（`.zteplus`），设置口令导出加密 `ZTEP1`，覆盖 DNS/去广告/设备/WOL/IPv6/SideStore 等可移植配置（不含口令与令牌）。
3. **可控单文件自升级**：支持面板内**一键在线更新**（经官方加速源 `dl.zteplus.org` 下载）或本地上传 `zteplus.xz`，全程显示**实时下载/上传进度条、支持安全取消，并在面板内直接查看更新日志**；同时自动核验 CRC32 流、静态 AArch64 ELF、`/Plugin` 底线与内嵌 **80 字节 `ZTEPSIG1` Ed25519 签名尾标**。启动新版后进入 **35 秒只读试用窗口**（写接口返回 `HTTP 423 update_pending_readonly`），本机健康检查失败时尝试恢复可验证的上一版。没有可用上一版时保留 SSH，进入直连保护等待修复。

### 3.2 使用 `zteplus-tool ctl` 与 MCP 远程诊断

在控制台左侧「管理 → AI 与 MCP」开启局域网 MCP 并生成独立 Bearer 令牌后，可通过 `zteplus-tool ctl` 或支持 Streamable HTTP MCP 的 AI 客户端执行运维（路由器端提供 **33 个工具**：19 只读［含 `router_digest` 单次汇总］ + 6 标准写 + 6 默认锁定的 Level-3 原厂底层调优 + 2 默认锁定的原厂网页接口 `:80` 工具；`zteplus-tool mcp` 仅转接路由器已授权的操作；完整手册见 [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md)）：

在「AI 与 MCP」验证保存原厂后台密码（`POST /api/v1/ai/stock-web/verify`）时，若仅需在控制台「设备列表」将设备备注同步回原厂后台，可选择 **「仅保存密码（不开 AI 接口）」**（只保存隔离的 `stock-web.cred` 凭据，不开放给 AI）；开启原厂网页接口（`allow_stock_web`）后，AI 可通过 `stock_web_status` 查询设置，`stock_web_manage` 还需开启「允许 AI 修改配置」，默认只预览。原厂后台密码与 AI 访问令牌独立保存，选择 **「清除原厂后台密码」**（`DELETE /api/v1/ai/stock-web/credential`）可删除已存凭据并同步关闭原厂网页接口。

```bash
# 1) 保存路由器地址与 AI Bearer 令牌（或使用环境变量 ZTEPLUS_URL / ZTEPLUS_AI_TOKEN）
ZTEPlus-Tool ctl login --url http://192.168.5.1:9099 --token '<AI_BEARER_TOKEN>'

# 2) 常用只读诊断子命令
ZTEPlus-Tool ctl status
ZTEPlus-Tool ctl doctor
ZTEPlus-Tool ctl dns-logs --domain example.com
ZTEPlus-Tool ctl probe example.com
ZTEPlus-Tool ctl capture --iface br0 --duration 5
ZTEPlus-Tool ctl call router_logs '{"source":"daemon","lines":80}'

# 3) 作为 stdio MCP 桥接挂载到仅支持 stdio 的本地客户端
ZTEPlus-Tool mcp
```

### 3.3 升级中兴官方固件

关闭静默升级仅屏蔽后台静默推送，**不影响在原厂后台 `192.168.5.1` 手动检测并升级官方固件**。

- **切勿先点「彻底还原原厂」**（会删除固化 SSH，若新固件收紧 Telnet 可能导致无法重新接入）。
- **推荐流程**：导出 `.zteplus` 便携配置 → 在 `ZTEPlus-Tool` 执行 **「标准卸载（保留 SSH）」** → 在 `192.168.5.1` 手动升级并等待重启 → 用 `ZTEPlus-Tool` 复检 SSH、**为新固件补存一份 `config.bin` 冷备**、复核静默升级开关 → 一键重新安装并导入 `.zteplus`。
- 若已在原厂界面直接点更新，`/Plugin` 与 `usercfg` 独立于固件槽位，启动异常时 `init.sh` 会回退原厂直连；Level-3 原厂调优会在固件变化后自动锁定，重新核验新固件冷备后方可解锁。

### 3.4 通用扩展插件平台（Beta）

社区插件市场现提供 **9 款独立开源（MIT 协议）的官方 ARM64 插件**（`lan-speed` / `ddns` / `wireguard` / `tailscale` 完整与精简双变体 / `home-dns` / `net-capture` / `smart-qos` / `ssh-tunnel` / `mcast-relay`）与 **官方统一公共底座**（`zteplus-box`，内置 9 款官方插件核心并向社区开放安全沙箱 Lua 5.1 与 7 项微工具）。在控制台「插件」页可直接拖入本地 `.rpkg` 导入（支持未签名本地包与同 ID 平滑升级），或在「探索市场」按 7 大固定分类与近期热度筛选、直接粘贴任意 GitHub 仓库链接，全部公开社区仓库均走 SHA-256 验签镜像加速，并支持按本机架构与 `/Plugin` 余量自动匹配版本、弱网自动断点续传与一键取消；更新主程序不会自动安装或授权任何插件，完整操作见[插件 Beta 指引](PLUGIN-BETA.md)与[插件目录说明](../plugins/README.md)。

### 3.5 安全模式与紧急恢复

在 [ZTEPlus 工具箱](../companion/README.md#网络与插件救援)连接页或工作台打开「网络与插件救援」，先查状态。已有 SSH 可用时无需开启 MCP。旧版工具箱提供的六项本机 AI 操作已停用，请改由机主手动执行。

| 遇到的问题 | 建议操作 |
|---|---|
| 面板打不开，主程序仍有响应 | 查插件状态，先停用可疑项再对比网络。插件自报异常只能作为线索。试用中先结束试用并核对版本。有可验证的上一版时可回退，回退后保持停用。删除会清除该项的配置、授权与历史版本。 |
| 主程序也不响应，SSH 可用 | 选「恢复原厂直连」，分别核对当前停服与下次禁启。过滤及设备暂停会暂时失效，另用电脑或手机确认宽带。重新启动或保留设置修复主程序，再恢复插件管理。原有插件授权会清除，插件保持停用，完整版自动化恢复调度。此后再选回退或删除。 |
| 操作中途掉线 | 重连后先查状态，避免重复执行。若提示维护锁仍在，确认没有其他维护在进行，再重启设备。完整版安装中断留下 `.installing` 时会跳过启动，请用工具箱修复安装，勿手动删标记。 |
| SSH 和面板都不可用 | 检查本机连接、网关与原厂管理页。工具箱无法核对插件状态。恢复出厂可能丢失宽带和无线设置，也不保证清除扩展文件。 |

**安装与备份分开核对。** 工具箱只自动选择通过同目录签名清单校验的离线包。自编译包仍可手选，在界面核对来源与摘要后确认。升级空间不足时保留原版，先在本机保存设置和恢复包，再分步重装。备份完整并不能证明来自这台设备，同型号、同地址也不能代替身份核对。缺少同机证据时可查看备份，请重新采集当前设备的冷备。

### 3.6 多台中兴路由器与 EasyMesh 组网

- **普通 EasyMesh 组网（推荐只装主路由）**：中兴 EasyMesh 副路由工作在二层透明桥接模式，下挂终端的 DHCP、DNS 与上网流量仍全部经过主路由。**只在主路由安装 ZTEPlus 即可覆盖全屋设备**，副路由无需重复安装。
- **进阶玩法（把副路由当成扩展 ARM64 插件节点）**：若主路由闪存或内存余量紧张，想把部分插件分流到副路由运行，请按以下顺序操作：
  1. **先安装再组回 Mesh**：进入 EasyMesh `Slave` 状态后，原厂 Web 会锁定 `config.bin` 导入导出接口；请先在独立路由状态下用 `ZTEPlus-Tool` 完成 SSH 与 ZTEPlus 安装，再重新组回 Mesh，并在主路由为副路由绑定固定局域网 IP（如 `192.168.5.2`；控制台默认监听 `0.0.0.0:9099`）。
  2. **关闭副路由本机 DNS 接管避免冲突**：在副路由 `:9099` 面板中**关闭去广告、清空加密 DNS 上游与自定义 Hosts**；ZTEPlus 会自动停止本机 `:1054` 并撤除 `br0` 上的 DNS 劫持与 `DNS6_GUARD`（切换为「原厂 DNS 直通」），副路由即变成零干扰的纯插件 / SSH / MCP 节点。
  3. **避免重复服务打架**：不要在主、副路由同时配置写同一域名的 DDNS、重复广播同一网段的 Tailscale 子网路由或重复开启 SideStore 反射器；EasyMesh 下的无线参数统一在主路由调整。
  4. **机型自启边界**：`BE3600 Pro (SR7011)` 使用的原厂 `uuplugind` 在 AP / 桥接 / Mesh 副路由模式下会跳过开机自启。采用 `PluginInfo` 的机型使用不同的启动机制，仍需按机型和固件验证冷启动。
- **多台分网段独立使用（级联二级路由）**：关闭 EasyMesh 并错开 LAN 网段（例如 `192.168.5.1` 与 `192.168.6.1`）时，工具箱会自动按目标 IP 生成独立配置，各自安装运行互不冲突。

---

## 4. 两档可逆复原原厂（在 `ZTEPlus-Tool` 中操作）

1. **标准卸载（推荐，保留 SSH）**：
   - 在 `ZTEPlus-Tool` →「高级工具」→ **卸载 ZTEPlus**；
   - 清理 `zteplus` 自启条目、运行规则与安装目录，**保留 SSH、Wi-Fi、宽带拨号及原厂 `uu`/`wanchen`**。
2. **彻底还原原厂**：
   - 在 `ZTEPlus-Tool` →「高级工具」→ **彻底还原原厂**；
   - 仅移除由工具箱创建的增强与 SSH 组件、恢复静默升级开关原始值、最后关闭新增的明文 Telnet；默认保留宽带与 Wi-Fi（也可在确认后手动在原厂 Web 导入冷备 `config.bin`）。
3. **复原后核验**：运行 `python3 tools/health_check.py --live` 与 `python3 tools/verify_backup.py --dir backups/<时间戳>-stock --live`（如保留 SSH），确认 `FAIL=0` 且零残留。

---

## 5. 相关文档

| 文档 | 内容 |
| :--- | :--- |
| [`docs/README.md`](README.md) | 文档中心总索引与仓库导航地图 |
| [`docs/FAQ.md`](FAQ.md) | 常见问题解答（安装拦截、SSH 超时、恢复后测速异常与应急救援） |
| [`docs/REPORT.md`](REPORT.md) | 提问前必读与问题反馈格式（含群内 `#标签` 一键复制模板） |
| [`docs/DISCLAIMER.md`](DISCLAIMER.md) | 免责声明与安全边界（完整条款） |
| [`docs/QQ-GROUP.md`](QQ-GROUP.md) | QQ 群规与交流约定 |
| [`docs/ADAPT-REQUEST.md`](ADAPT-REQUEST.md) | 新机型适配申请指南（可能结果、实测后果与专项免责） |
| [`companion/README.md`](../companion/README.md) | 五端工具箱 `ZTEPlus-Tool`（Win / macOS / Linux / Android / iOS）使用与构建说明 |
| [`tools/README.md`](../tools/README.md) | 离线核验、只读巡检与静态 Dropbear 可复现构建脚本 |
| [`docs/COMPATIBILITY.md`](COMPATIBILITY.md) | 机型、固件与宿主机兼容性矩阵 |
| [`docs/devices/README.md`](devices/README.md) | 12 款支持机型硬件档案索引（11 款全链路验证，BE7200 Max 卸载待验） |
| [`SOURCE-OFFER.md`](../SOURCE-OFFER.md) | GPL-3.0 对应源码与可复现构建命令 |
| [`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) | 第三方许可证声明与 2.0 正式发行的 15 个文件清单 |
| [`docs/design/API-CONTRACT.md`](design/API-CONTRACT.md) | HTTP API v1 与 Streamable HTTP MCP 契约 |
| [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md) | AI 路由器运维排障手册（33 个路由器内置工具，插件按安装单独授权） |
