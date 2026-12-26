<div align="center">

<img src="web/src/mark.svg" width="80" height="80" alt="ZTEPlus Logo" />

# ZTEPlus

**原厂固件，无损增强。**

中兴原厂路由器的开源开 SSH 工具箱与免刷机增强面板——**全程一部手机即可搞定**，保留原厂 Wi-Fi 7 与硬件加速，带热加载插件市场和原生 AI（MCP）支持，随时一键还原。

<sub>免电脑 · 免网线 · 独立开 SSH 工具箱 · 热加载插件 · 原生 AI (MCP)</sub>

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml"><img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/MiohalationM/zteplus/releases"><img src="https://img.shields.io/github/v/release/MiohalationM/zteplus?label=release&color=0c8f6c" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Core-GPL--3.0-2563eb" alt="Core GPL-3.0" /></a>
  <a href="#官方插件生态"><img src="https://img.shields.io/badge/Plugins-MIT-10b981" alt="Official Plugins MIT" /></a>
  <img src="https://img.shields.io/badge/Go-Zero_Deps-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
  <a href="https://qm.qq.com/q/lRM06u19rW"><img src="https://img.shields.io/badge/QQ%E7%BE%A4-1020223454-12B7F5" alt="QQ 交流群 1020223454" /></a>
</p>

<p>
  <b>简体中文</b> · <a href="README_EN.md">English</a> · <a href="https://zteplus.org">官网与文档</a> · <a href="https://zteplus.org/demo/">在线体验</a> · <a href="#致谢与声明">QQ 群 1020223454</a>
</p>

<p>
  <a href="#为什么选-zteplus">核心亮点</a> ·
  <a href="#ai-与-mcp">AI 与 MCP</a> ·
  <a href="#官方插件生态">插件生态</a> ·
  <a href="#界面一览">界面一览</a> ·
  <a href="#3-分钟上手">快速开始</a> ·
  <a href="#支持机型">支持机型</a> ·
  <a href="#还原与维护">还原维护</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web 控制台网络总览" width="100%" />
</picture>

</div>

---

## 为什么选 ZTEPlus

- **📱 全程手机搞定**：不用电脑、不用网线，手机连上路由器 Wi-Fi 就能自动冷备、开 SSH 并装好面板；日常管理同样适配手机浏览器。
- **🧰 独立全平台工具箱**：完全脱离面板，不装控制台也能单独拿去冷备配置、开关 Telnet、固化永久 SSH 和关闭静默升级。
- **🤖 原生接入 AI（MCP）**：用 AI 直接查路由状态、排障、调原厂无线与硬件加速，装上的第三方插件也能自动接入；仓库还配了 AI 指南，写新插件和适配新机型也能让 AI 帮着干。
- **⚡ 零刷机，释放多核且保留硬件加速**：不动原厂系统分区，原厂 Wi-Fi 7、硬件转发与官方后台原样保留；自动解除原厂启动器遗留的 CPU0 单核限制，让控制台、加密 DNS 与插件充分利用多核（避开与 CPU0 网卡中断争抢），缓存日志全走内存，异常自动恢复直连。
- **🧩 热加载插件、官方公共组件 & USB 扩展**：安装、配置、换图标、启停和卸载全都免重启；一次装好官方公共组件 `zteplus-box`，其余官方插件轻量版仅约 **`9–30 KiB`**（省 ~82% 闪存、内存降 ~60%），支持外接 USB 扩展存储（Beta）；侧栏新增「远程访问」集中管理穿透与组网，装插件缺公共组件时可一键顺带配好，空间不足还能原位清理旧备份。
- **🛡️ 开箱即用的家庭网络工具**：内置加密 DNS、域名过滤、按设备限速、游戏主机直连、远程唤醒与 IPv6 放行等常用功能。

---

## AI 与 MCP

内置局域网 MCP 服务端（支持常见 AI 客户端接入），并随仓附带 AI 指南——无论是日常管路由、调原厂设置，还是写新插件、适配新机型，都能直接让 AI 帮着做：

- **操控面板与排障**：对话查网速、联网设备、DNS 延迟与过滤命中，按设备限速或放行；默认只读、逐项权限可控，修改前自动快照并支持一键回滚。
- **调优原厂底层设置**：经工具箱核验同固件冷备并二次确认后，可直接让 AI 诊断并调优原厂无线、信道、硬件加速、DHCP 与端口转发，超时未确认自动回退。
- **第三方插件接入 & 生态适配**：声明支持的插件装好即默认接入路由器只读 MCP（日志自动脱敏、不碰配置与凭据）；配合 [`插件适配指南`](skills/zteplus-plugin-adapt/SKILL.md) 可让 AI 辅助封装新插件。
- **AI 辅助适配新路由器**：基于三层多机型架构，贴出脱敏后的真机探测信息，按 [`机型适配指南`](skills/zteplus-device-adapt/SKILL.md) 即可让 AI 辅助完成新机型适配 PR。

---

## 官方插件生态

8 款官方插件与官方公共组件均独立开源维护（统一 **MIT 协议**，方便直接参考与二开），打开面板 **「插件 → 探索市场」** 或侧栏 **「远程访问」** 即可一键验签安装，也支持本地拖入 `.rpkg` 与自定义插件图标：

| 插件 | 简介 | 轻量版体积 | 真机验证 |
| :--- | :--- | :---: | :--- |
| [**官方公共组件 `zteplus-box`**](https://github.com/MiohalationM/zteplus-plugin-box) | 8 合 1 官方公共组件，一次安装供全部 8 款官方插件共用，省约 82% 闪存与 60% 物理内存 | `~2.89 MiB`<br /><sub>一次安装 · 全员共用</sub> | ✅ BE5100 |
| [**内网测速 `lan-speed`**](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | 浏览器一键测内网 Wi-Fi 上下行速率、延迟抖动与点位对比 | **`~15 KiB`** | ✅ BE5100 |
| [**动态域名 `ddns`**](https://github.com/MiohalationM/zteplus-plugin-ddns) | 多平台动态域名同步，支持 IPv6 动态前缀拼接与断线重连即刻更新 | **`~15 KiB`** | ✅ BE5100 |
| [**回家组网 `wireguard`**](https://github.com/MiohalationM/zteplus-plugin-wireguard) | 内置用户态 WireGuard 服务端，手机扫码连回家，保留硬件加速 | **`~30 KiB`** | ✅ BE5100 |
| [**异地组网 `tailscale`**](https://github.com/MiohalationM/zteplus-plugin-tailscale) | 免公网 IP 扫码绑定与子网路由，自动匹配精简核心并支持内网穿透联动 | **`~3.65 MiB`**<br /><sub>含精简核心</sub> | ✅ 精简版 BE5100<br />🧪 完整版待验 |
| [**内网域名 `home-dns`**](https://github.com/MiohalationM/zteplus-plugin-home-dns) | 给 NAS / 设备配好记的内网域名、通配符分流与家庭守护 | **`~15 KiB`** | ✅ BE5100 |
| [**全屋抓包 `net-capture`**](https://github.com/MiohalationM/zteplus-plugin-net-capture) | 纯 Go `AF_PACKET` + BPF 全屋按设备抓包、域名透视与 Wireshark PCAP 导出 | **`~9 KiB`** | ✅ BE5100 市场直装运行 |
| [**智能流控 `smart-qos`**](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | HTB + 内核 `fq_codel` 上行防卡顿、游戏/交互优先与单设备限速，保留 FFE 加速 | **`~12 KiB`** | 🧪 离线全绿待真机 |
| [**SSH 内网穿透 `ssh-tunnel`**](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | 免服务端安装 SSH 反向穿透网关，三步引导向导连接 VPS 或 Cloudflare，支持单端口泛域名入口、TOTP 2FA 与限时关门 | **`~20 KiB`** | ✅ BE5100 |

> <sub>说明：以上为搭配官方公共组件后的轻量版增量体积（`tailscale` 含精简核心）；不装公共组件时的独立版安装包仍可在各插件 GitHub Releases 中作为可选备用。</sub>

**自己做插件很简单（非常欢迎用 AI 辅助开发）：**

- **无固件 SDK 门槛，免真机本地联调**：只需 `manifest.json` + 静态程序（甚至纯 HTML / Shell 脚本），鉴权、Web 反代、主题同步、网络接入与 AI MCP 均由宿主自动托管；支持 `rpkg init` 一键脚手架与 `rpkg dev` 本地模拟宿主，不连路由器也能完成界面与宿主能力桥调试。
- **官方公共组件 & USB 扩展（`v2.1+`）**：搭配官方 [`zteplus-box`](https://github.com/MiohalationM/zteplus-plugin-box)（`~2.89 MiB`，一次安装全员共用），8 款官方插件轻量版仅占 `9–30 KiB`（`tailscale` 含精简核心 `~3.65 MiB`，总闪存省约 82%、物理内存降 ~60%）；同时支持小闪存 `zteplus-compact` 与只读发现的 USB 外置存储托管（Beta，单包最高 `128 MiB`；详见 [`RPKG-V1.md`](docs/design/RPKG-V1.md) 与 [`MULTICALL-PLUGIN-BOX-POC.md`](docs/design/MULTICALL-PLUGIN-BOX-POC.md)）。
- **AI 开箱即用**：把 [`插件适配 Skill`](skills/zteplus-plugin-adapt/SKILL.md)、起步模板（[`ui-starter`](plugins/ui-starter/README.md) / [`home-note`](plugins/home-note/README.md)）和上面任意一款 MIT 官方插件喂给 AI 编程助手，即可快速封装现有开源工具并通过离线校验。
- **独立发布分享**：在自己的 GitHub 仓库发布 Release，就能直接贴进面板插件市场安装更新，无需向主仓提审；也欢迎来 [Discussions](https://github.com/MiohalationM/zteplus/discussions) 分享作品。

---

## 界面一览

### 手机端体验（安装 + 日常管理，全程无需电脑）

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png"><img src="docs/assets/mobile-overview.png" alt="手机端网络总览" width="100%" /></a>
      <br /><b>网络总览</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png"><img src="docs/assets/mobile-devices.png" alt="手机端设备管控" width="100%" /></a>
      <br /><b>设备管控</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png"><img src="docs/assets/mobile-dns.png" alt="手机端加密 DNS 与过滤" width="100%" /></a>
      <br /><b>加密 DNS 与过滤</b>
    </td>
  </tr>
</table>

### 独立全平台工具箱（不装面板也能单独开 SSH / 冷备）

<table>
  <tr>
    <td width="75%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png"><img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus 工具箱桌面端" width="100%" /></a>
      <br /><b>桌面端</b>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png"><img src="docs/assets/toolbox-mobile.png" alt="ZTEPlus 工具箱手机端" width="100%" /></a>
      <br /><b>手机端</b>
    </td>
  </tr>
</table>

### 插件生态 & AI（MCP）中心

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugins-light.png"><img src="docs/assets/plugins-light.png" alt="插件中心" width="100%" /></a>
      <br /><b>插件中心</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugin-market-light.png"><img src="docs/assets/plugin-market-light.png" alt="社区插件市场" width="100%" /></a>
      <br /><b>探索市场</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png"><img src="docs/assets/ai-mcp-light.png" alt="AI 与 MCP 中心" width="100%" /></a>
      <br /><b>AI 与 MCP 中心</b>
    </td>
  </tr>
</table>

<details>
<summary><b>更多桌面端截图（联网设备 / DNS 与过滤 / 实用工具）</b></summary>

<br />

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/devices-light.png"><img src="docs/assets/devices-light.png" alt="联网设备管理" width="100%" /></a>
      <br /><b>联网设备管理</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/dns-adblock-light.png"><img src="docs/assets/dns-adblock-light.png" alt="加密 DNS 与过滤" width="100%" /></a>
      <br /><b>加密 DNS 与过滤</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/utilities-light.png"><img src="docs/assets/utilities-light.png" alt="家庭实用工具" width="100%" /></a>
      <br /><b>家庭实用工具</b>
    </td>
  </tr>
</table>

</details>

---

## 3 分钟上手

全程约 **3～5 分钟**，保留原有宽带拨号与 Wi-Fi，准备路由器原厂管理员密码即可开始：

1. **下载全平台工具箱**：前往 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases)（或引导页 [`zteplus.org`](https://zteplus.org)）下载对应手机或电脑版本（手机端支持 Android APK 与 iOS 未签名 IPA）。
2. **连上路由器 Wi-Fi**：打开工具箱，输入路由器地址（默认 `192.168.5.1`）与原厂管理密码，工具箱会自动完成机型体检并导出校验原厂冷备。
3. **按需二选一**：
   - **一键安装全套**：自动冷备 → 固化永久公钥 SSH 并关临时 Telnet → 关闭静默升级 → 启动控制台，完成后浏览器访问 **`http://192.168.5.1:9099`**。
   - **仅开启永久 SSH**：不装面板，只拿工具箱做冷备、固化永久 SSH 和关闭静默升级。

<details>
<summary><b>首次运行系统提示 & 备份保存提醒</b></summary>

- **Windows 拦截提示**：点「更多信息 → 仍要运行」；后续新版支持在工具箱内直接「一键更新」。
- **macOS 未公证提示**：先对照 Release 页面 `SHA256SUMS.txt` 核对校验和，再在「系统设置 → 隐私与安全性」点「仍要打开」，并在弹窗允许本地网络权限。
- **备份位置**：桌面端冷备与 SSH 私钥保存在用户目录 `Documents/ZTEPlus`（删工具箱不丢）；手机端（Android / iOS）请在冷备完成后点「导出」另存到下载目录、文件 App 或网盘。
- **纯 Wi-Fi 提示**：首次开临时 Telnet 时路由器会重启约 1 分钟，期间切勿断电；恢复后确认设备回连该路由器 Wi-Fi，向导会自动续跑。

</details>

---

## 支持机型

详细硬件参数与各档位说明见 [`兼容性矩阵`](docs/COMPATIBILITY.md) 与 [`真机硬件档案`](docs/devices/README.md)：

| 路由器型号 | 后台板号 | 最低固件 | 工具箱（冷备 / SSH） | 控制台 |
| :--- | :--- | :--- | :---: | :---: |
| **[问天 BE7200 Max](docs/devices/SR7420.md)** | `SR7420` | `V1.0.0.2B4.8000` | 冷备及 SSH 已实测 | 完整版安装与重启已实测，卸载待验 |
| **问天 BE7200 Pro+** | `SR7410` | `V1.0.0.7B4.8000+` | ✅ 真机验证 | ✅ 完整版 |
| **问天 BE6800 Pro+** | `SR7310` | `V1.0.0.4B8.8000+` | ✅ 真机验证 | ✅ 完整版 |
| **[星云 MAX（纯有线 5×2.5G）](docs/devices/SR1010.md)** | `SR1010` | `V1.0.0.2B7.8000+` | ✅ 真机验证 | ✅ 完整版 |
| **巡天 BE5100 Pro+** | `SR7110` | `V1.0.0.4B8.8000+` | ✅ 真机验证 | ✅ 完整版 |
| **巡天 BE5100** | `SR7100` | `V1.0.0.4B8.8000+` | ✅ 真机验证 | ✅ 完整版 |
| **巡天 BE3600 Pro** | `SR7011` | `V1.0.0.2B4.8000+` | ✅ 真机验证 | ✅ 紧凑版 |
| **[巡天 AX3000 Pro+](docs/devices/SR6110.md)** | `SR6110` | `V1.0.0.5B7.8000+` | ✅ 真机验证 | 🧪 Lite ARM64 (Beta) |
| **[AX5400 Pro+](docs/devices/SR6211.md)** | `SR6211` | `V1.0.0.7B6.8000+` | ✅ 真机验证 | 🧪 Lite ARM64 (Beta) |
| **巡天 AX3000** | `E2631` | `V1.0.0.7B6.8000+` | ✅ 真机验证 | 🧪 Lite (Beta) |
| **[巡天青春版 AX1500](docs/devices/SR6001T.md)** | `SR6001T` | `V1.0.0.4B3.8000+` | ✅ 冷备与 Telnet（无持久 SSH） | ❌ 仅工具箱 |
| **[巡天 AX3000T](docs/devices/E2631T.md)** | `E2631T` | `V1.0.0.8B6.8000+` | ✅ 冷备与 Telnet（无持久 SSH） | ❌ 仅工具箱 |
| **其他中兴机型** | 晴天 / 问天等 | — | 🤝 欢迎适配 | 🤝 支持 AI 辅助 |

> <sub>**巡天 BE3600 Pro（`SR7011`）提示**：采用原厂 `uuplugind` 自启（仅路由模式生效，AP/桥接模式不支持自启）。若已安装原厂网易 UU 加速器（`/Plugin/uuplugin`），`ZTEPlus-Tool` 默认只读保护不覆盖，并提供可选的 **Beta 安全备份 + 链式共存** 开关（彻底还原时自动恢复原厂 UU 文件），详见 [`docs/devices/SR7011.md`](docs/devices/SR7011.md)。</sub>
>
> <sub>有未适配机型？直接提交 [新机型适配申请](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml)，或对照 [`AI 机型适配指南`](skills/zteplus-device-adapt/SKILL.md) 参与适配 PR。</sub>

<details>
<summary><b>底层优化与真机实测参考（多核调度 / DNS 吞吐 / 256M 内存占用）</b></summary>

<br />

中兴原厂插件启动器默认将子进程绑在 CPU0（与网卡 / Wi-Fi 中断同核）。ZTEPlus（含 Lite）启动时自动解除进程 CPU0 亲和性限制，让控制台、DNS 引擎与 `.rpkg` 插件调度到所有在线核心——**不超频、不修改原厂频率 / 中断 / FFE 硬件加速**，收益集中在 DNS 过滤与路由器本机插件算力：

- **解除启动器 CPU0 单核限制**：问天 BE6800 Pro+（`SR7310`）有线本机 TCP 4 流慢路径对照，单绑 CPU0 为 **`541.8 Mbps`**、切至空闲 CPU1 为 **`728.4 Mbps`**；巡天 AX3000（`E2631`，Lite）满载 3.5 万条过滤规则，单核与双核调度阶段分别记录 **`1,893.6 QPS`** 与 **`3,923.0 QPS`**。
- **高并发低延迟 DNS 引擎**：巡天 BE5100 Pro+（`SR7110`）有线 32 并发实测，本地过滤命中 **`7,369.3 QPS`**、上游解析 **`3,256.8 QPS`**。
- **256 MiB 小内存机型友好**：巡天 BE3600 Pro（`SR7011`，紧凑档）8 并发 DNS **`1,154.7 QPS`**（P99 **`11.15 ms`**），带载仍余 **`60.5–72.5 MiB`** 可用内存。

<sub>以上为对应固件历史真机基线（不代表原厂 FFE 硬件转发上限），完整测试条件与复测口径见 [`docs/design/DEVICE-VALIDATION.md`](docs/design/DEVICE-VALIDATION.md)。</sub>

</details>

---

## 还原与维护

所有日常维护与恢复均可在工具箱内一键完成（完整排障见 [`安装与恢复指南`](docs/INSTALL-AND-RESTORE.md)）：

- **忘记面板密码**：在工具箱顶部点 **「重置面板密码」**。
- **升级 ZTEPlus & 换机恢复**：在面板「系统与维护」支持**一键在线更新**（经官方加速源 `dl.zteplus.org` 下载，带实时进度条、取消下载与内置更新日志预览），也支持本地拖入签名 `.xz` 固件包，或用工具箱保留配置原地升级；导出 `.zteplus` 配置备份时自动附带不含密钥的插件配置配方，换机或恢复后可在插件中心按需一键还原。
- **升级中兴官方固件**：**切勿先点彻底还原**；推荐先在工具箱点「标准卸载（保留 SSH）」→ 原厂后台升级 → 补存新版冷备再装回。
- **多台中兴 / EasyMesh 组网**：日常组网**只装主路由即可覆盖全屋**；如需把副路由当成扩展插件节点分担闪存与内存，先在独立状态下安装再组回 Mesh，并在副路由关闭去广告与自定义 DNS 上游即可零冲突共存（详见 [`多机与 EasyMesh 说明`](docs/INSTALL-AND-RESTORE.md#36-多台中兴路由器与-easymesh-组网)，注：`BE3600 Pro` 桥接/副路由模式不支持原厂自启）。
- **两档恢复原厂**：工具箱提供 **标准卸载（保留 SSH，秒恢复直连）** 与 **彻底还原原厂（移除 SSH，保留宽带与 Wi-Fi）**。

<details>
<summary><b>开发者入口：免真机本地预览（<code>--dev-mock</code>）、离线构建与文档索引</b></summary>

<br />

无需路由器即可在本地启动完整控制台预览（默认密码 `zteplus-dev-mock`）：

```bash
(cd web && npm ci && npm run build)
(cd src/zteplus && go run -tags devmock . --dev-mock --listen 127.0.0.1:9099)
# 访问 http://127.0.0.1:9099
```

离线测试命令（与 CI 对齐）：

```bash
(cd src/zteplus && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd companion && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd web && npm test && npm run build)
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

| 分类 | 文档入口 |
| :--- | :--- |
| **使用与工具箱** | [`文档总索引`](docs/README.md) · [`安装与恢复`](docs/INSTALL-AND-RESTORE.md) · [`工具箱说明`](companion/README.md) · [`Python 离线脚本`](tools/README.md) |
| **机型与适配** | [`兼容性矩阵`](docs/COMPATIBILITY.md) · [`硬件档案`](docs/devices/README.md) · [`适配规范`](docs/DEVICE-ADAPTATION.md) · [`AI 适配 Skill`](skills/zteplus-device-adapt/SKILL.md) · [`AGENTS.md`](AGENTS.md) |
| **架构与插件** | [`总体架构`](docs/design/ARCHITECTURE-DESIGN.md) · [`API 与 MCP 契约`](docs/design/API-CONTRACT.md) · [`插件契约 RPKG v1 / v1.1 / v1.2`](docs/design/RPKG-V1.md) · [`AI 插件 Skill`](skills/zteplus-plugin-adapt/SKILL.md) |
| **版本与协议** | [`发行说明与更新日志`](docs/versions/README.md) · [`路线图`](docs/ROADMAP.md) · [`可复现构建`](SOURCE-OFFER.md) · [`第三方声明`](THIRD_PARTY_NOTICES.md) · [`贡献指南`](CONTRIBUTING.md) |

</details>

---

## 致谢与声明

- **开源协议**：主仓库以 **GNU GPL v3.0**（[`LICENSE`](LICENSE)）开源；8 款官方独立插件与官方公共组件 `zteplus-plugin-box` 仓库均以 **MIT License** 开源。
- **社区交流**：欢迎加入 [QQ 交流群 `1020223454`](https://qm.qq.com/q/lRM06u19rW)（日常交流与中兴新机型适配互助），或在 [`GitHub Discussions`](https://github.com/MiohalationM/zteplus/discussions) 与 [`LINUX DO`](https://linux.do) 社区交流反馈。

<details>
<summary>📱 展开扫码加入 QQ 交流群（群号 <code>1020223454</code>）</summary>

<br />
<a href="https://qm.qq.com/q/lRM06u19rW"><img src="docs/assets/qq-group-qr.png" width="240" alt="ZTEPlus QQ 交流群二维码（1020223454）" /></a>

</details>
- **致谢**：感谢 [`Dropbear`](https://github.com/mkj/dropbear)、[`musl libc`](https://musl.libc.org/)、[`Preact`](https://github.com/preactjs/preact)、[`Vite`](https://github.com/vitejs/vite)、[`mkst/zte-config-utility`](https://github.com/mkst/zte-config-utility) 及中兴路由器开源社区（完整清单见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)）。
- **声明**：非中兴通讯（ZTE）官方项目，与中兴通讯无关联或背书。仅面向用户合法拥有的自有零售设备，全部操作均在局域网本机凭原厂管理员密码完成，不含任何免密未授权漏洞，不分发原厂固件或闭源转发核心。请在遵守当地法律法规的前提下使用，操作前务必先完成原厂 `config.bin` 冷备，使用风险自担。
