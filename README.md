<div align="center">

<img src="web/src/mark.svg" width="80" height="80" alt="ZTEPlus Logo" />

# ZTEPlus

**原厂固件，无损增强。**

面向中兴原厂路由器的 **独立开 SSH 工具箱** 与 **免刷机增强面板**——按需二选一：不装面板也能用工具箱安全冷备、固化持久 SSH；装上面板则可**全程一部手机搞定**热加载插件应用、加密 DNS 与原生 AI（MCP）运维，保留原厂 Wi-Fi 7 与硬件加速，随时一键还原。

<sub>独立开 SSH 工具箱 · 手机直装应用 · 零遥测离线可用 · 热加载插件 · 原生 AI (MCP)</sub>

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml"><img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/MiohalationM/zteplus/releases"><img src="https://img.shields.io/github/v/release/MiohalationM/zteplus?label=release&color=0c8f6c" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Core-GPL--3.0-2563eb" alt="Core GPL-3.0" /></a>
  <a href="#插件生态"><img src="https://img.shields.io/badge/Plugins-MIT-10b981" alt="Official Plugins MIT" /></a>
  <img src="https://img.shields.io/badge/Go-Zero_Deps-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
  <a href="https://qm.qq.com/q/lRM06u19rW"><img src="https://img.shields.io/badge/QQ%E7%BE%A4-1020223454-12B7F5" alt="QQ 交流群 1020223454" /></a>
  <a href="docs/SPONSORS.md"><img src="https://img.shields.io/badge/%E8%B5%9E%E8%B5%8F%E4%B8%8E%E8%87%B4%E8%B0%A2-%E6%94%AF%E6%8C%81%E7%BB%B4%E6%8A%A4-946ce6" alt="赞赏与致谢名单" /></a>
</p>

<p>
  <b>简体中文</b> · <a href="README_EN.md">English</a> · <a href="https://zteplus.org">官网与文档</a> · <a href="https://zteplus.org/demo/">在线体验</a> · <a href="docs/SPONSORS.md">致谢与赞赏名单</a> · <a href="https://qm.qq.com/q/lRM06u19rW">QQ 群 1020223454</a>
</p>

<p>
  <a href="#核心特点">核心特点</a> ·
  <a href="#ai-与-mcp">AI 与 MCP</a> ·
  <a href="#3-分钟上手">快速开始</a> ·
  <a href="#界面预览">界面预览</a> ·
  <a href="#插件生态">插件生态</a> ·
  <a href="#支持机型">支持机型</a> ·
  <a href="#还原与维护">还原维护</a> ·
  <a href="#致谢与支持">致谢支持</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web 控制台网络总览" width="100%" />
</picture>

</div>

---

## 核心特点

- **🧰 独立开 SSH 工具箱（`ZTEPlus-Tool`）**：完全独立于面板，不装控制台也能单独使用；手机与电脑通用，连上 Wi-Fi 即可自动识别机型、强制完成原厂 `config.bin` 字节级往返冷备、固化持久公钥 SSH 并自动关闭明文 Telnet 与静默升级，随时一键还原原厂。
- **📱 一部手机搞定，装应用更省心**：无需电脑、无需网线，用手机（Android / iOS）连上路由器 Wi-Fi 即可完成冷备、开 SSH 与装面板；手机浏览器直接管理路由，在插件市场一键验签安装各种实用应用。
- **⚡ 零刷机、多核调度且保留硬件加速**：不动原厂系统分区，原厂 Wi-Fi 7、FFE 硬件转发与官方后台原样保留；自动解除原厂启动器 CPU0 单核限制，缓存与日志全走内存，异常自动恢复直连。
- **🔒 纯局域网、零遥测、无中心服务器**：无需注册登录、无数据上报与外链脚本，断外网也能正常打开管理面板，并**支持本地包离线升级与离线导入插件**；路由器核心纯 Go 标准库零第三方依赖，源码公开可审计。
- **🧩 热加载插件生态 & USB 扩展**：应用安装、配置、换图标、启停与卸载全部免重启；搭配官方公共底座 `zteplus-box` 后，多数官方轻量包仅 **`9–30 KiB`**（Tailscale slim 含精简核心约 **`3.65 MiB`**），并支持外接 USB 扩展存储与双向迁移。
- **🛡️ 开箱即用的家庭网络工具**：内置加密 DNS（DoT/DoH）、本地通用域名过滤、按设备限速、游戏主机直连、远程唤醒与 IPv6 放行。

---

## AI 与 MCP

内置局域网 MCP 服务和配套 AI 指南——日常管路由、自己写插件，甚至适配手里的中兴新机型，都能直接交给 AI 帮忙做：

- **日常管路由与调优**：内置 33 项 MCP 工具，直接用自然语言查网速、排障、管原厂 `:80` 网页设置，或在冷备二次确认后调优无线与硬件加速；装好的插件也会自动接入（修改前自动快照、随时可回滚）。详见 [`AI 运维指南`](skills/zteplus-router/SKILL.md) · [`API 与 MCP 说明`](docs/design/API-CONTRACT.md)。
- **帮写新插件**：把 [`插件开发指南`](skills/zteplus-plugin-adapt/SKILL.md) 和 MIT 起步模板喂给 AI，几分钟就能做出轻量 Lua 或静态二进制 `.rpkg` 应用，支持免真机本地联调（模板见 [`plugins/README.md`](plugins/README.md)）。
- **帮适配新机型**：手里的中兴型号还没支持？贴出脱敏后的硬件探测信息，照着 [`机型适配指南`](skills/zteplus-device-adapt/SKILL.md) 和 [`AGENTS.md`](AGENTS.md) 就能让 AI 协助起草适配 PR。

---

## 3 分钟上手

全程约 **3～5 分钟**，保留原有宽带拨号与 Wi-Fi，准备路由器原厂管理员密码即可开始：

1. **下载工具箱**：前往 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases) 或引导页 [`zteplus.org`](https://zteplus.org) 下载对应手机或电脑版本。
2. **连上路由器 Wi-Fi**：打开工具箱，输入路由器地址（默认 `192.168.5.1`）与原厂管理密码，工具箱自动识别机型并导出校验原厂冷备。
3. **按需二选一**：
   - **仅用工具箱开 SSH**：不装面板，只做原厂冷备、固化永久公钥 SSH、关明文 Telnet 与静默升级。
   - **一键安装全套面板**：在固化 SSH 后继续安装控制台，完成后手机或电脑浏览器打开 **`http://192.168.5.1:9099`** 即可使用。

<details>
<summary><b>首次运行系统提示 & 备份保存提醒</b></summary>

- **Windows 拦截提示**：点「更多信息 → 仍要运行」；后续新版支持在工具箱内直接更新。
- **macOS 未公证提示**：先对照 Release 页面 `SHA256SUMS.txt` 核对校验和，再在「系统设置 → 隐私与安全性」点「仍要打开」，并在弹窗允许本地网络权限。
- **备份位置**：桌面端冷备与 SSH 私钥保存在 `Documents/ZTEPlus`（删工具箱不丢）；手机端（Android / iOS）支持直接绑定系统外置备份目录在冷备或固化 SSH 后自动同步留底，也可随时单独导出私钥或打包 `.zip` 另存。
- **纯 Wi-Fi 提示**：首次开临时 Telnet 时路由器会重启约 1 分钟，期间切勿断电；恢复后确认设备回连该路由器 Wi-Fi，向导会自动续跑。

</details>

---

## 界面预览

想先点着体验完整界面？直接访问 [**在线交互演示 `zteplus.org/demo/`**](https://zteplus.org/demo/)。

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png"><img src="docs/assets/toolbox-mobile.png" alt="ZTEPlus 工具箱手机端" width="100%" /></a>
      <br /><sub><b>手机端工具箱</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png"><img src="docs/assets/mobile-overview.png" alt="手机端网络总览" width="100%" /></a>
      <br /><sub><b>手机端总览</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png"><img src="docs/assets/mobile-devices.png" alt="手机端设备管控" width="100%" /></a>
      <br /><sub><b>设备管控</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png"><img src="docs/assets/mobile-dns.png" alt="手机端加密 DNS 与过滤" width="100%" /></a>
      <br /><sub><b>加密 DNS 与过滤</b></sub>
    </td>
  </tr>
</table>

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png"><img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus 工具箱桌面端" width="100%" /></a>
      <br /><sub><b>独立桌面工具箱</b></sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugin-market-light.png"><img src="docs/assets/plugin-market-light.png" alt="社区插件市场" width="100%" /></a>
      <br /><sub><b>探索插件市场</b></sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png"><img src="docs/assets/ai-mcp-light.png" alt="AI 与 MCP 中心" width="100%" /></a>
      <br /><sub><b>AI 与 MCP 中心</b></sub>
    </td>
  </tr>
</table>

<details>
<summary><b>更多桌面端截图（插件中心 / 联网设备 / DNS 与过滤 / 实用工具）</b></summary>

<br />

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/plugins-light.png"><img src="docs/assets/plugins-light.png" alt="插件中心" width="100%" /></a>
      <br /><sub><b>插件中心</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/devices-light.png"><img src="docs/assets/devices-light.png" alt="联网设备管理" width="100%" /></a>
      <br /><sub><b>联网设备管理</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/dns-adblock-light.png"><img src="docs/assets/dns-adblock-light.png" alt="加密 DNS 与过滤" width="100%" /></a>
      <br /><sub><b>加密 DNS 与过滤</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/utilities-light.png"><img src="docs/assets/utilities-light.png" alt="家庭实用工具" width="100%" /></a>
      <br /><sub><b>家庭实用工具</b></sub>
    </td>
  </tr>
</table>

</details>

---

## 插件生态

9 款官方插件与官方公共底座（[`zteplus-box`](https://github.com/MiohalationM/zteplus-plugin-box)）均以 **MIT** 独立开源；在面板 **「插件 → 探索市场」** 即可一键验签安装，也支持本地离线拖入 `.rpkg` 包与自定义图标：

- **官方应用**：[`内网测速`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) · [`动态域名 DDNS`](https://github.com/MiohalationM/zteplus-plugin-ddns) · [`WireGuard 回家`](https://github.com/MiohalationM/zteplus-plugin-wireguard) · [`Tailscale 异地组网`](https://github.com/MiohalationM/zteplus-plugin-tailscale) · [`内网域名`](https://github.com/MiohalationM/zteplus-plugin-home-dns) · [`全屋抓包`](https://github.com/MiohalationM/zteplus-plugin-net-capture) · [`智能流控`](https://github.com/MiohalationM/zteplus-plugin-smart-qos) · [`SSH 内网穿透`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) · [`IPTV 组播转单播`](https://github.com/MiohalationM/zteplus-plugin-mcast-relay)
- **查看完整列表与自己做插件**：各插件轻量体积、零编译 Lua 5.1 / Go 静态二进制模板及免审核上架社区市场指南，统一见 [**插件生态与开发指南（`plugins/README.md`）**](plugins/README.md)。

---

## 支持机型

已覆盖中兴 **问天、巡天、晴天、星云** 等主流系列（按硬件自动匹配完整版 / 紧凑版 / 256M 轻量版 Lite Beta / 仅工具箱四类档位），连接后由工具箱自动识别板号与适用档位，无需手填参数：

- 查看完整支持型号、最低固件版本与各机型说明 → [**兼容性矩阵**](docs/COMPATIBILITY.md) · [**真机硬件档案**](docs/devices/README.md)（实测性能基线见 [`DEVICE-VALIDATION.md`](docs/design/DEVICE-VALIDATION.md)）
- 暂未收录的型号 → [**提交新机型适配申请**](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml) 或按 [**AI 适配指南**](skills/zteplus-device-adapt/SKILL.md) 参与适配 PR

---

## 还原与维护

所有日常维护与恢复均可在工具箱内一键完成（完整排障见 [`安装与恢复指南`](docs/INSTALL-AND-RESTORE.md)）：

- **忘记面板密码**：在工具箱顶部点 **「重置面板密码」**。
- **在线或离线升级 & 换机恢复**：面板「系统与维护」支持**一键在线更新**（经 `dl.zteplus.org` 官方加速源下载，带进度条与更新日志），也支持**本地拖入签名 `.xz` 离线升级**或通过工具箱保留配置原地升级；导出的 `.zteplus` 配置备份自动附带不含密钥的插件配置配方，换机后可按需还原。
- **升级中兴官方固件**：**切勿先点彻底还原**；推荐先在工具箱点「标准卸载（保留 SSH）」→ 原厂后台升级 → 补存新版冷备再装回。
- **多台中兴 / EasyMesh 组网**：日常组网**只装主路由即可覆盖全屋**；如需把副路由作为扩展插件节点分担闪存与内存，先在独立状态下安装再组回 Mesh，并在副路由关闭去广告与自定义 DNS 上游即可零冲突共存（详见 [`多机与 EasyMesh 说明`](docs/INSTALL-AND-RESTORE.md#36-多台中兴路由器与-easymesh-组网)）。
- **两档恢复原厂**：工具箱提供 **标准卸载（保留 SSH，秒恢复直连）** 与 **彻底还原原厂（移除 SSH，保留宽带与 Wi-Fi）**。

<details>
<summary><b>开发者入口：免真机本地预览（<code>--dev-mock</code>）、离线测试与文档索引</b></summary>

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
| **使用与工具箱** | [`文档总索引`](docs/README.md) · [`安装与恢复`](docs/INSTALL-AND-RESTORE.md) · [`常见问题`](docs/FAQ.md) · [`工具箱说明`](companion/README.md) · [`Python 离线脚本`](tools/README.md) |
| **机型与适配** | [`兼容性矩阵`](docs/COMPATIBILITY.md) · [`硬件档案`](docs/devices/README.md) · [`适配规范`](docs/DEVICE-ADAPTATION.md) · [`AI 适配 Skill`](skills/zteplus-device-adapt/SKILL.md) · [`AGENTS.md`](AGENTS.md) |
| **架构与插件** | [`总体架构`](docs/design/ARCHITECTURE-DESIGN.md) · [`API 与 MCP 契约`](docs/design/API-CONTRACT.md) · [`插件契约 RPKG`](docs/design/RPKG-V1.md) · [`AI 插件 Skill`](skills/zteplus-plugin-adapt/SKILL.md) |
| **版本与协议** | [`发行说明`](docs/versions/README.md) · [`路线图`](docs/ROADMAP.md) · [`可复现构建`](SOURCE-OFFER.md) · [`第三方声明`](THIRD_PARTY_NOTICES.md) · [`贡献指南`](CONTRIBUTING.md) |

</details>

---

## 致谢与支持

> 感谢每一位以任何形式参与 ZTEPlus 建设的人，无论你的名字是否出现在贡献者列表中，你都是这个开源生态的一部分。

衷心感谢每一位 [**代码贡献者**](https://github.com/MiohalationM/zteplus/graphs/contributors)、**开源插件开发者**、**提出需求建议 / 反馈问题与参与真机测试的社区朋友**、底层开源项目以及每一位**自愿赞赏支持者**——查看完整 [**致谢与赞赏名单**](docs/SPONSORS.md)。

个人业余开源维护，全部功能与官方插件永久免费、无付费墙。如果 ZTEPlus 帮你省下了折腾时间，欢迎请作者喝杯咖啡，顺便帮续个 AI 订阅 ☕——微信赞赏**写备注按备注上榜，未写备注默认打码仅留末字**，详见 [**署名规则与赞赏名单**](docs/SPONSORS.md)。

<table>
  <tr>
    <td align="center" valign="top">
      <a href="https://qm.qq.com/q/lRM06u19rW"><img src="docs/assets/qq-group-qr.png" height="160" alt="ZTEPlus QQ 交流群二维码（1020223454）" /></a><br />
      <sub>📱 <a href="https://qm.qq.com/q/lRM06u19rW">QQ 交流群 <code>1020223454</code></a> · <a href="docs/QQ-GROUP.md">群规</a></sub>
    </td>
    <td align="center" valign="top">
      <a href="docs/SPONSORS.md"><img src="docs/assets/sponsor-wechat.png" height="160" alt="微信赞赏码（弥央弥央亮晶晶）" /></a><br />
      <sub>☕ 微信赞赏 · <a href="https://afdian.com/a/miohalation">爱发电</a> · <a href="docs/SPONSORS.md">致谢名单</a></sub>
    </td>
  </tr>
</table>

<sub>核心以 <a href="LICENSE">GNU GPL v3.0</a> 开源，官方插件与公共底座以 MIT 开源，第三方组件详见 <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a>；也可在 <a href="https://github.com/MiohalationM/zteplus/discussions">GitHub Discussions</a> 与 <a href="https://linux.do">LINUX DO</a> 交流反馈。非中兴通讯（ZTE）官方项目，按「现状（AS IS）」免费提供，仅限自有设备局域网凭管理员密码使用，操作前请先完成原厂冷备并阅读 <a href="docs/DISCLAIMER.md">免责声明</a>。</sub>
