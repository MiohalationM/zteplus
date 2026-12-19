<div align="center">

<img src="web/src/mark.svg" width="84" height="84" alt="ZTEPlus Logo" />

# ZTEPlus

**不换系统，只加能力。**

新手也能轻松上手的开源中兴路由器增强套件——不刷机、无需电脑，一部手机即可安装，配网排障还能交给 AI。

<sub>免网线纯 Wi-Fi 可用 · 保留原厂 Wi-Fi 7 与硬件加速 · 附独立四端工具箱 <code>ZTEPlus-Tool</code> · 随时一键还原原厂</sub>

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml">
    <img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/MiohalationM/zteplus/releases">
    <img src="https://img.shields.io/badge/release-v1.1.0-0c8f6c" alt="Release v1.1.0" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-GPL--3.0-2563eb" alt="License GPL-3.0" />
  </a>
  <img src="https://img.shields.io/badge/Go-Pure_Stdlib-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
  <img src="https://img.shields.io/badge/ZTEPlus--Tool-Android%20%7C%20Win%20%7C%20macOS%20%7C%20Linux-475569" alt="ZTEPlus-Tool Platforms" />
</p>

<p>
  <a href="#核心能力">核心能力</a> ·
  <a href="#界面一览">界面一览</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#支持设备">支持设备</a> ·
  <a href="#维护与还原">维护与还原</a> ·
  <a href="#文档与致谢">文档与致谢</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web 控制台网络总览" width="100%" />
</picture>

</div>

---

## 核心能力

> 在你熟悉的中兴原厂固件上装一个可随时卸载的增强层：好用的原厂体验原样保留，常用进阶能力开箱即用，不懂参数还能直接让 AI 帮你配。

基于中兴原厂 `/Plugin` 插件机制运行，不改动系统分区，完整保留原厂 **Wi-Fi 7 驱动、硬件转发加速（FFE / NPU）、官方 Web 与 App**；日常缓存与日志驻留内存、零闪存磨损，任何异常自动回退原厂直连。

- **📱 新手零门槛，一部手机免网线开箱**：不刷机、不用电脑、纯 Wi-Fi 即可安装；写入前自动备份原厂配置，随时一键卸载或还原，不怕折腾坏。附多平台独立工具箱 **`ZTEPlus-Tool`**，**不装面板也能单独备份配置、开关 Telnet、一键固化永久 SSH 与关闭静默升级**。
- **🤖 原生 AI（MCP），对话快速配网与排障**：内置局域网 MCP 服务端与运维手册，接入任意支持 MCP 的 AI 助手后，不懂网络术语也能直接对话配网、迁移常见客户端规则或排查打不开与误杀；支持只读模式、逐项权限开关与改前自动快照回滚，核验备份后还可按需开启原厂底层联合调优与断联自动恢复。
- **🛡️ 开箱即用，去广告与加密 DNS**：内置实测零误杀过滤规则组合与公共加密 DNS 测速优选，一键启用、自动更新，支持内网自定义域名（如 `nas.lan`），**无需开启代理即可独立生效**。
- **🏠 全屋管控与家庭实用工具**：按设备限速、定时暂停上网、游戏主机纯净直连，附可选 `meow-rs` 分流、网络唤醒（WOL）、SideStore 无线续签、IPv6 动态前缀放行、Home Assistant 桥接与 `.cpk` 插件；纯 Go 标准库零依赖控制面，支持配置快照与验签更新。

---

## 界面一览

Web 控制台原生适配**手机端与桌面端**，装好后局域网浏览器打开即用；安装与维护均由 `ZTEPlus 工具箱`（`ZTEPlus-Tool`）完成（详见 [`companion/README.md`](companion/README.md)）。

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png">
        <img src="docs/assets/mobile-overview.png" alt="手机端网络总览" width="100%" />
      </a>
      <br />
      <b>手机端 · 网络总览</b>
      <br />
      <sub>实时网速、分流与过滤一键开关</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png">
        <img src="docs/assets/mobile-devices.png" alt="手机端联网设备管理" width="100%" />
      </a>
      <br />
      <b>手机端 · 联网设备</b>
      <br />
      <sub>按设备分流、限速与主机纯净直连</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png">
        <img src="docs/assets/mobile-dns.png" alt="手机端 DNS 与去广告" width="100%" />
      </a>
      <br />
      <b>手机端 · DNS 与去广告</b>
      <br />
      <sub>加密 DNS 优选、缓存命中与规则过滤</sub>
    </td>
  </tr>
</table>

<table>
  <tr>
    <td width="75%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png">
        <img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus 工具箱桌面端" width="100%" />
      </a>
      <br />
      <b>ZTEPlus 工具箱 · 桌面端（Windows / macOS / Linux）</b>
      <br />
      <sub>免网线纯 Wi-Fi 可用 · 机型体检、自动冷备、单独开 SSH 或一键安装全套</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png">
        <img src="docs/assets/toolbox-mobile.png" alt="ZTEPlus 工具箱 Android 端" width="100%" />
      </a>
      <br />
      <b>工具箱 · Android</b>
      <br />
      <sub>无需电脑，连 Wi-Fi 即装</sub>
    </td>
  </tr>
</table>

<details>
<summary><b>查看更多桌面端控制台截图（设备管理 / DNS 去广告 / 实用工具 / AI MCP）</b></summary>

<br />

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/devices-light.png">
        <img src="docs/assets/devices-light.png" alt="联网设备与分流策略" width="100%" />
      </a>
      <br />
      <b>联网设备与按设备策略</b>
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/dns-adblock-light.png">
        <img src="docs/assets/dns-adblock-light.png" alt="DNS 优选与规则过滤" width="100%" />
      </a>
      <br />
      <b>DNS 优选与规则过滤</b>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/utilities-light.png">
        <img src="docs/assets/utilities-light.png" alt="家庭实用工具与插件生态" width="100%" />
      </a>
      <br />
      <b>家庭实用工具与插件生态</b>
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png">
        <img src="docs/assets/ai-mcp-light.png" alt="AI 调试与 MCP 权限中心" width="100%" />
      </a>
      <br />
      <b>AI 调试与 MCP 权限中心</b>
    </td>
  </tr>
</table>

</details>

---

## 快速开始

全程约 **3～5 分钟**，保留原有宽带拨号与 Wi-Fi 配置。开始前请确认路由器已处于对应机型的已验证固件基线（如 BE5100 `V1.0.0.4B8.8000+`、BE7200 Pro+ `V1.0.0.7B4.8000+`），并准备好原厂管理密码。

### 1. 下载 `ZTEPlus 工具箱`（`ZTEPlus-Tool`）

前往 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases) 获取对应平台单文件工具箱（手机直装支持 Android，暂不支持 iOS）：

| 平台 | 下载文件 | 系统要求与启动方式 |
| :--- | :--- | :--- |
| **Android**（无需电脑） | `ZTEPlus-Tool-android-arm64.apk` | Android 8.0+（`arm64-v8a`），安装后连上路由器 Wi-Fi 直接打开 |
| **Windows** | `ZTEPlus-Tool-windows-amd64.exe` | Win10 (1607+) / Win11，单文件绿色版双击打开 |
| **macOS** | `ZTEPlus-Tool-darwin-arm64.zip` / `amd64.zip` | macOS 12+，解压后双击 `启动 ZTEPlus 工具箱.command` |
| **Linux** | `ZTEPlus-Tool-linux-amd64` / `arm64` | 静态二进制，`chmod +x` 后直接运行 |

<details>
<summary><b>首次运行系统安全提示与备份保管说明</b></summary>

- **Windows**：首次如遇蓝色 SmartScreen 提示，点击 **「更多信息 → 仍要运行」**；后续新版可在工具箱内直接「一键更新工具箱」，免重复弹窗。
- **macOS**：首次如提示未验证开发者，前往「系统设置 → 隐私与安全性」点击 **仍要打开**，并在弹窗询问本地网络权限时点 **允许**；后续新版同样支持工具箱内原地验签更新，无需重复授权。
- **备份保管**：桌面端原厂冷备与 SSH 私钥保存在独立用户目录（`文档/ZTEPlus` 或 `~/Documents/ZTEPlus`），删除工具箱不丢失；**Android 端**保存在应用沙箱内，冷备完成后请在工具内点击 **「导出」** 另存到手机下载目录或云盘。

</details>

### 2. 连接路由器并自动冷备

连上该路由器的 Wi-Fi（免网线纯 Wi-Fi 即可，电脑也可接有线 LAN 口），在工具箱中输入路由器地址（自动探测网关，默认 `192.168.5.1`）与原厂管理密码。写入前工具箱会先完成机型体检，并自动导出校验原厂 `config.bin`。

### 3. 一键安装（或仅开 SSH）

在向导中按需二选一：

- **一键安装 ZTEPlus 全套（推荐）**：自动完成原厂冷备 → 固化独立公钥 SSH（验通后关闭临时 Telnet）→ 关闭 4 项静默升级开关 → 安装并启动控制台。完成后访问 **`http://192.168.5.1:9099`** 即可设置密码使用；不懂参数可以直接点选内置推荐组合，或在面板开启「AI 运维（MCP）」让 AI 助手帮你对话配网与排障。
- **仅开启 SSH（不装面板）**：只做原厂冷备、固化永久公钥 SSH 与关闭静默升级，适合纯 SSH 玩家。

> 首次开启临时 Telnet 时路由器会自动重启约 1 分钟，期间请勿断电；如使用纯 Wi-Fi 连接，路由器重启后请留意设备已回连该路由器 Wi-Fi，工具箱会自动继续后续步骤。

---

## 支持设备

| 机型 | 后台型号 | 验证固件 | `ZTEPlus-Tool`（冷备 / SSH） | `ZTEPlus`（完整增强） |
| :--- | :--- | :--- | :---: | :---: |
| **中兴巡天 BE5100** | `ZXSLC SR7100` | `V1.0.0.4B8.8000+` | ✅ 真机验证 | ✅ 真机验证 |
| **中兴问天 BE7200 Pro+** | `ZXSLC SR7410` | `V1.0.0.7B4.8000+`（实测 `7B4` / `8B4`） | ✅ 真机验证 | ✅ 真机验证 |
| 其他中兴原厂插件系机型 | 如 BE5100 Pro+ / BE7200 MAX 等 | `4B8+` 等 | 🤝 欢迎适配 PR | 🤝 欢迎适配 PR |

> [!TIP]
> **欢迎一起适配更多中兴路由器（同家族新机改动通常很小）**：现已通过联发科与高通双平台验证三层多机型架构（`DeviceProfile` + `hwprofile` 运行期探测 + 无线/底层适配器），支持先做轻量 **Tier 1（工具箱 / SSH）** 再补 **Tier 2（完整面板）**。
> - **不懂代码但有真机**：直接提交 [新机型适配申请](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml) 报备型号与固件版本，标注愿意协助测试即可。
> - **懂开发或用 AI 助手**：克隆仓库后对照 [`AGENTS.md`](AGENTS.md)、[`skills/zteplus-device-adapt/SKILL.md`](skills/zteplus-device-adapt/SKILL.md) 与 [`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md) 即可快速完成适配 PR。

> [!NOTE]
> **平台验证进度**：路由器本体、Windows (`amd64`) 与 macOS (Apple Silicon `arm64`) 端 `ZTEPlus-Tool` 已真机验证；macOS (`amd64`) / Linux / Android 端已通过自动化构建与核心单元测试，欢迎实机体验并反馈。

---

## 维护与还原

所有日常维护与恢复均可在 `ZTEPlus 工具箱` 中一键完成：

| 常见场景 | 操作方式 |
| :--- | :--- |
| **忘记控制台密码** | 工具箱顶部点击 **「重置面板密码」** 即可重设 |
| **升级 ZTEPlus** | 在 Web 控制台「系统与维护」上传新版 `zteplus.xz`（自动 Ed25519 验签），或用工具箱保留配置一键升级 |
| **升级中兴官方固件** | 关闭静默升级不影响去 `192.168.5.1` 手动更新。**切勿先点彻底还原（会删 SSH）**；推荐先在工具箱「标准卸载（保留 SSH）」再升官方固件，升完用工具箱补存新版冷备并装回（即使已在原厂界面直接点更新，通常也不伤网，升完用工具箱复检补冷备即可） |
| **标准卸载（保留 SSH）** | 工具箱 →「高级工具」→ **卸载 ZTEPlus**：立即清理运行规则并恢复原厂直连，保留 SSH 入口 |
| **彻底还原原厂** | 工具箱 →「高级工具」→ **彻底还原原厂**：移除 ZTEPlus 与 SSH、关闭 Telnet（默认保留宽带与 Wi-Fi，可选回灌冷备 `config.bin`） |

<details>
<summary><b>进阶方式：Python 命令行安装与还原（零 pip 依赖）</b></summary>

仅需 Python 3.10+，完整说明见 [`docs/INSTALL-AND-RESTORE.md`](docs/INSTALL-AND-RESTORE.md)：

```powershell
$env:ROUTER_PW = "<路由器原厂管理密码>"

python tools/backup.py --label baseline
python tools/verify_backup.py --dir backups/baseline --live
python tools/health_check.py --live
python tools/zteplus_setup.py install --daemon dist/zteplus.xz --core-xz dist/meow-rs.xz

# 卸载（默认保留 SSH） / 彻底还原原厂
python tools/zteplus_setup.py restore-stock
python tools/zteplus_setup.py restore-stock --tier full --confirm-full-stock --restore-config-bin
```

</details>

<details>
<summary><b>本地模拟体验与开发者指南</b></summary>

无需真机即可在本地启动模拟路由器预览完整 Web 控制台：

```bash
cd web && npm ci && npm run build
cd ../src/zteplus && go run . --dev-mock --listen 127.0.0.1:9099
# 访问 http://127.0.0.1:9099 （默认密码：zteplus-dev-mock）
```

运行全套离线检查与测试：

```bash
cd src/zteplus && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd ../companion && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd ../web && npm test && npm run build
cd .. && python -m unittest discover -s tools
```

交叉编译与可复现构建见 [`SOURCE-OFFER.md`](SOURCE-OFFER.md) 与 [`companion/README.md`](companion/README.md)；仓库结构与贡献规范见 [`AGENTS.md`](AGENTS.md) 与 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

</details>

---

## 文档与致谢

| 分类 | 文档入口 |
| :--- | :--- |
| **安装与工具箱** | [`安装与恢复指南`](docs/INSTALL-AND-RESTORE.md) · [`ZTEPlus 工具箱说明`](companion/README.md) · [`工具箱架构设计`](docs/COMPANION-ARCHITECTURE.md) |
| **机型适配与贡献** | [`机型适配 PR 规范`](docs/DEVICE-ADAPTATION.md) · [`AI 新机型适配工作流`](skills/zteplus-device-adapt/SKILL.md) · [`BE7200 Pro+ 适配案例`](docs/CASE-STUDY-SR7410.md) · [`AI 适配规范 (AGENTS.md)`](AGENTS.md) · [`贡献指南`](CONTRIBUTING.md) · [`兼容性矩阵`](docs/COMPATIBILITY.md) |
| **架构与接口** | [`总体架构设计`](docs/ARCHITECTURE-DESIGN.md) · [`API 与 MCP 契约`](docs/API-CONTRACT.md) · [`原厂底层调优设计`](docs/MCP-STOCK-TUNING-DESIGN.md) · [`插件开发规范`](docs/PLUGIN-DESIGN.md) |
| **版本与合规** | [`v1.1.0 发布说明`](docs/versions/v1.1.0.md) · [`v1.0.0 发布说明`](docs/versions/v1.0.0.md) · [`路线图`](docs/ROADMAP.md) · [`可复现构建`](SOURCE-OFFER.md) · [`第三方声明`](THIRD_PARTY_NOTICES.md) · [`GPL-3.0`](LICENSE) |

### 致谢

本项目参考并使用了以下优秀开源项目与社区成果（完整清单与许可证见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) 与 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)）：

- [`meow-rs`](https://github.com/meow-rs/meow-rs)（MIT）：默认轻量流量分流核心（发版 CI 从上游锁定提交自动交叉编译）
- [`Dropbear`](https://github.com/mkj/dropbear)（MIT-style）：`ZTEPlus-Tool` 内嵌轻量 SSH 运行时
- [`Preact`](https://github.com/preactjs/preact) & [`Vite`](https://github.com/vitejs/vite)（MIT）：零外链离线 Web 控制台
- [`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat) & [`mihomo`](https://github.com/MetaCubeX/mihomo)（GPL-3.0）：`.mrs` 规则格式与备选核心支持
- [`mkst/zte-config-utility`](https://github.com/mkst/zte-config-utility) 与中兴路由器开源社区：Type-4 `config.bin` 容器格式与机型研究参考

### 声明

- 本项目以 **GNU GPL v3.0**（[`LICENSE`](LICENSE)）开源发布，为非商业独立社区项目，与中兴通讯（ZTE）无任何官方关联。
- 仅面向个人局域网网络管理、DNS 优选、自定义流量分流与嵌入式系统技术研究。
- 请在遵守当地法律法规的前提下使用，操作前务必先完成原厂 `config.bin` 冷备；设备改动与使用风险由使用者自行承担。
