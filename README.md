<div align="center">

<img src="web/src/mark.svg" width="84" height="84" alt="ZTEPlus Logo" />

# ZTEPlus

**面向中兴原厂固件路由器的零刷机开源增强套件 · 附可独立使用的四端工具箱 `ZTEPlus-Tool`**

不刷机 · 不拆机 · 免网线（纯 Wi-Fi 可用）· 保留 Wi-Fi 7 与原厂硬件加速 · 四端一键开箱 · 随时一键还原原厂

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml">
    <img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" />
  </a>
  <a href="https://github.com/MiohalationM/zteplus/releases">
    <img src="https://img.shields.io/badge/release-v1.0.0-0c8f6c" alt="Release v1.0.0" />
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-GPL--3.0-2563eb" alt="License GPL-3.0" />
  </a>
  <img src="https://img.shields.io/badge/Go-Pure_Stdlib-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
  <img src="https://img.shields.io/badge/ZTEPlus--Tool-Win%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-475569" alt="ZTEPlus-Tool Platforms" />
</p>

<p>
  <a href="#核心特性">核心特性</a> ·
  <a href="#独立工具箱-zteplus-tool">独立工具箱</a> ·
  <a href="#web-控制台界面预览">界面预览</a> ·
  <a href="#支持设备与机型适配">支持设备</a> ·
  <a href="#安装与使用教程">安装教程</a> ·
  <a href="#日常维护与还原原厂">还原原厂</a> ·
  <a href="#文档与开源合规">文档导航</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web 控制台网络总览" width="100%" />
</picture>

</div>

---

## 核心特性

ZTEPlus 基于中兴原厂 `/Plugin` 插件机制运行，不改动系统分区，在完整保留原厂 **Wi-Fi 7 驱动、硬件转发加速（FFE / NPU）、原厂 Web 与 APP** 的前提下，提供轻量、可逆的原厂安全增强；任何异常均可自动回退原厂直连，并可随时通过 `ZTEPlus 工具箱` 一键卸载或还原原厂。

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🧰 轻量四端工具箱 <code>ZTEPlus-Tool</code>（可独立使用）</h4>
      <p>提供 <b>Windows / macOS / Linux / Android</b> 单文件绿色版工具箱（约 8 MiB，零外部依赖）。<b>免网线纯 Wi-Fi 即可操作，不安装 ZTEPlus 面板也可单独使用</b>：原厂 <code>config.bin</code> 冷备校验、开关 Telnet、一键固化公钥 SSH、关闭静默升级与还原原厂。</p>
    </td>
    <td width="50%" valign="top">
      <h4>🛡️ 加密 DNS 优选与规则过滤</h4>
      <p>支持常用公共加密 DNS 测速优选与内网自定义域名（如 <code>nas.lan</code>）；提供实测零误杀规则组合一键启用、统一自动更新周期与自定义黑白名单。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>🔀 可选自定义流量分流</h4>
      <p>按需开关基于 <code>meow-rs</code> 的自定义规则分流与按设备策略，关闭时全部走原厂硬件直连，兼容原厂游戏加速与游戏主机直连场景。</p>
    </td>
    <td width="50%" valign="top">
      <h4>🏠 家庭实用工具与扩展生态</h4>
      <p>内建按设备限速/暂停上网、网络唤醒（WOL）、SideStore 局域网无线续签、IPv6 动态前缀端口放行、Home Assistant 桥接、消息通知与扩展插件支持。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>🪶 轻量安全，零日常闪存磨损</h4>
      <p>控制面采用纯 Go 标准库零依赖实现，日常缓存与日志驻留内存、零闪存磨损；写入前强制校验原厂冷备，支持配置快照导入导出与签名校验更新。</p>
    </td>
    <td width="50%" valign="top">
      <h4>🤖 可选 AI 运维接入（MCP）</h4>
      <p>内置局域网 Streamable HTTP MCP 服务端与 29 项细粒度权限开关，可按需接入 Claude Code、Codex 等 AI 工具辅助诊断网络与调整配置。</p>
    </td>
  </tr>
</table>

---

## 独立工具箱 `ZTEPlus-Tool`

如果你**不需要安装 ZTEPlus 控制台**，只想给中兴路由器安全备份原厂配置、开启长期公钥 SSH 或关闭后台静默升级，可以直接单独下载轻量工具箱 **`ZTEPlus 工具箱`（`ZTEPlus-Tool`）**（单文件约 **8 MiB**，无需 Python/Node，开箱即用）：

- **原厂配置冷备与往返校验**：自动导出、解码并逐字节校验 `config.bin`，自动区分「纯净原厂」与「当前快照」，支持单份导出与迁移包打包导入/导出。
- **LAN Telnet 开关**：SSH 就绪时即时切换，无 SSH 时自动走冷备 → 补丁 → 往返校验 → 原厂导入配置安全路径。
- **一键固化永久公钥 SSH**：内置 MIT Dropbear 2026.94 运行时与每机独立 Ed25519 密钥，多设备接入自动极速追加公钥并支持查看/移除已授权公钥，验证登录后自动关闭明文 Telnet 并提供一键复制 SSH 命令与 `~/.ssh/config` 写入。
- **关闭原厂静默升级**：一键关闭 4 项原厂后台自动升级开关，防止固件静默更新导致环境失效。
- **可选安装/维护 ZTEPlus 与原地验签升级**：支持国内 GitHub Releases 加速镜像自动回退（全程强制 Ed25519 签名与 SHA-256 校验）、自动探测默认网关、桌面端**一键原地验签更新工具箱**（升级不再重复触发 macOS/Windows 首次授权弹窗）、恢复原厂前自动预检执行计划、一键复制脱敏排障报告与重置面板密码。

完整命令行参数（`--cli`、`ctl`、`mcp`）与跨端说明详见 [`companion/README.md`](companion/README.md)。

<table>
  <tr>
    <td width="75%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png">
        <img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus 工具箱桌面端界面" width="100%" />
      </a>
      <br />
      <b>桌面端 · ZTEPlus 工具箱（Windows / macOS / Linux）</b>
      <br />
      <sub>免网线纯 Wi-Fi 即可操作（有线/无线均可）· 机型体检、自动冷备原厂配置、纯开 SSH 或一键安装全套</sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png">
        <img src="docs/assets/toolbox-mobile.png" alt="Android ZTEPlus 工具箱向导" width="100%" />
      </a>
      <br />
      <b>手机端 · Android</b>
      <br />
      <sub>连上路由器 Wi-Fi 即可操作</sub>
    </td>
  </tr>
</table>

---

## Web 控制台界面预览

### 移动端界面

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png">
        <img src="docs/assets/mobile-overview.png" alt="手机端 Web 控制台网络总览" width="100%" />
      </a>
      <br />
      <b>手机端 · 网络总览</b>
      <br />
      <sub>实时网速曲线、分流与过滤一键开关</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png">
        <img src="docs/assets/mobile-devices.png" alt="手机端联网设备管理" width="100%" />
      </a>
      <br />
      <b>手机端 · 联网设备</b>
      <br />
      <sub>按设备分流、限速、暂停上网与主机直连</sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png">
        <img src="docs/assets/mobile-dns.png" alt="手机端 DNS 优选与规则过滤" width="100%" />
      </a>
      <br />
      <b>手机端 · DNS 与去广告</b>
      <br />
      <sub>加密 DNS 优选、缓存命中与去广告管理</sub>
    </td>
  </tr>
</table>

### 桌面端界面

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/devices-light.png">
        <img src="docs/assets/devices-light.png" alt="联网设备与分流策略管理" width="100%" />
      </a>
      <br />
      <b>联网设备与按设备策略</b>
      <br />
      <sub>智能分流、仅去广告与游戏主机纯净直连，一目了然</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/dns-adblock-light.png">
        <img src="docs/assets/dns-adblock-light.png" alt="DNS 优选与规则过滤" width="100%" />
      </a>
      <br />
      <b>DNS 优选与规则过滤</b>
      <br />
      <sub>推荐组合一键启用、统一更新周期、去重预算可视化</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/utilities-light.png">
        <img src="docs/assets/utilities-light.png" alt="实用工具与扩展插件" width="100%" />
      </a>
      <br />
      <b>家庭实用工具与插件生态</b>
      <br />
      <sub>网络唤醒、IPv6 放行、SideStore 续签、HA 桥接与插件管理</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png">
        <img src="docs/assets/ai-mcp-light.png" alt="AI 调试与 MCP 权限中心" width="100%" />
      </a>
      <br />
      <b>AI 调试与 MCP 权限中心</b>
      <br />
      <sub>局域网 MCP 接入、分组与逐项工具权限开关、支持只读模式</sub>
    </td>
  </tr>
</table>

---

## 支持设备与机型适配

| 机型 | 后台型号 | 验证固件 | `ZTEPlus-Tool`（冷备 / SSH） | `ZTEPlus`（完整增强） |
| :--- | :--- | :--- | :---: | :---: |
| **中兴巡天 BE5100** | `ZXSLC SR7100` | `V1.0.0.4B8.8000+` | ✅ 真机验证 | ✅ 真机验证 |
| 其他中兴同平台原厂插件系机型 | 如 BE5100 Pro+ / BE7200 系列等 | `4B8+` 等 | 🤝 欢迎提交适配 PR | 🤝 欢迎提交适配 PR |

> [!TIP]
> **欢迎人工或使用 AI 辅助为其他中兴路由器提交适配 PR！**
> `ZTEPlus-Tool` 已将机型配置与密钥派生抽象为可扩展的 `DeviceProfile`（`companion/core/ztecfg/profile.go`），仓库根目录同时提供 **[`AGENTS.md`](AGENTS.md)**（可直接交由 Claude Code / Codex / Cursor 等 AI 助手按规范辅助适配），支持分级合并：
> - **Tier 1（轻量工具箱适配）**：新增机型 Profile，只需很少改动即可支持 `ZTEPlus-Tool` 冷备 `config.bin`、开关 Telnet 与固化永久 SSH；
> - **Tier 2（完整 ZTEPlus 适配）**：补齐硬件规格、`/Plugin` 空间与自启路径实测，解锁完整 Web 控制台与增强功能。
>
> 开发者与 AI 助手请先查阅 **[`AGENTS.md`](AGENTS.md)**、**[`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md)** 与 **[`CONTRIBUTING.md`](CONTRIBUTING.md)**（提交前须在真机完成验收并脱敏）；不熟悉代码也可直接通过 **[机型适配申请模板](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml)** 提交脱敏硬件信息。

> [!NOTE]
> **平台验证进度**：路由器本体、Windows (`amd64`) 与 macOS (Apple Silicon `arm64`) 端 `ZTEPlus-Tool` 已真机验证；macOS (`amd64`) / Linux / Android 端已通过自动化构建与核心单元测试，欢迎在实机上体验并反馈。

---

## 安装与使用教程

全程约 **3～5 分钟**，无需刷机、无需安装 Python，保留原有宽带拨号与 Wi-Fi 配置。

### 安装前准备

1. **确认固件版本**：打开原厂管理页 `http://192.168.5.1` → 系统信息，确认版本为 **`V1.0.0.4B8.8000` 或更高**（旧版 `3B7` 请先在原厂页面在线升级）。
2. **连接路由器网络**：电脑或 Android 手机连接该路由器的有线 LAN 口（推荐）或 Wi-Fi。
3. **准备好原厂管理密码**：即登录 `http://192.168.5.1` 的管理员密码。

### 第 1 步：下载并启动 `ZTEPlus 工具箱`（`ZTEPlus-Tool`）

从 [GitHub Releases](https://github.com/MiohalationM/zteplus/releases) 下载对应系统的工具箱（不含 iOS）：

| 平台 | 支持系统版本 | 下载文件 | 启动方式与说明 |
| :--- | :--- | :--- | :--- |
| **Windows** | Windows 10 (1607+) / Windows 11 (`x86_64`) | `ZTEPlus-Tool-windows-amd64.exe` | 单文件绿色版，双击直接打开向导窗口，无需管理员权限；首次弹出蓝色 SmartScreen（"Windows 已保护你的电脑"）点 **「更多信息 → 仍要运行」** 即可（不支持 Win7/8）；后续发现新版可在工具箱内直接「一键更新工具箱」免重复弹窗 |
| **macOS** | macOS 12+（含 13–15 / 26 / 27） | `ZTEPlus-Tool-darwin-arm64.zip`（Apple Silicon）<br />`ZTEPlus-Tool-darwin-amd64.zip`（Intel） | 解压后双击 **`启动 ZTEPlus 工具箱.command`**（内置 `使用说明.txt` 与裸二进制）；首次若提示未验证开发者，在「系统设置 → 隐私与安全性」点**仍要打开**即可，脚本会自动放行程序并打开界面；此后发现新版可在工具箱内「一键更新工具箱」原地验签替换，**无需每次更新都重新授权**；弹窗询问「允许访问本地网络」请点**允许**，用完关闭终端窗口即退出 |
| **Linux** | Linux Kernel 3.2+（任意主流发行版） | `ZTEPlus-Tool-linux-amd64` / `linux-arm64` | 完全静态二进制，终端执行 `chmod +x ZTEPlus-Tool-linux-* && ./ZTEPlus-Tool-linux-*` |
| **Android** | Android 8.0+（API 26+，`arm64-v8a`） | `ZTEPlus-Tool-android-arm64.apk` | 64 位侧载 APK，允许安装未知来源应用后直接安装打开 |

### 第 2 步：连接路由器并自动冷备原厂配置

1. 在工具箱向导中输入路由器地址（工具会自动探测当前默认网关并给出候选，BE5100 原厂默认 `192.168.5.1`）与原厂管理密码，点击连接。
2. 工具箱会自动完成机型识别、`/Plugin` 空间体检，并**在写入前自动导出并校验原厂 `config.bin`**（若连不上路由器，会自动检测本机 VPN/代理与网段并给出排查建议）。

> [!TIP]
> **备份保管提示**：桌面端冷备与 SSH 私钥保存在独立用户目录（如 Windows `文档\ZTEPlus`、macOS/Linux `~/Documents/ZTEPlus`），升级或删除工具箱都不会丢失；**Android 端**保存在应用内部存储，请务必在工具内点击 **「导出」** 将 `config.bin` 另存到手机下载目录或云盘。

### 第 3 步：选择「仅开启 SSH」或「一键安装 ZTEPlus 全套」

在工具箱「一键向导」中按需二选一：

- **一键安装 ZTEPlus 全套（推荐）**：自动依次完成 ① 原厂配置冷备 → ② 生成本机专属 Ed25519 密钥并固化局域网 SSH（验证通过后自动关闭临时明文 Telnet）→ ③ 关闭 4 项原厂后台静默升级开关 → ④ 写入 `/Plugin` 并启动 ZTEPlus 控制台（`:9099`）。
- **仅开启 SSH（不装面板）**：单独使用 `ZTEPlus-Tool` 完成原厂冷备、固化公钥 SSH 与关闭静默升级，不安装 Web 控制台，适合习惯纯 SSH 管理的用户。

> 首次开启临时 Telnet 时路由器会自动重启约 1 分钟，工具箱会自动等待重连并继续后续步骤，期间请勿断电。

### 第 4 步：首次登录 Web 控制台

1. 安装完成后点击工具箱中的 **「打开 ZTEPlus 控制台」**，或在局域网任意设备的浏览器访问 `http://192.168.5.1:9099`。
2. 首次访问按提示设置控制台管理密码即可进入。
3. 常用上手建议：
   - **去广告与 DNS 优选**：进入「DNS 与去广告」，可直接点选推荐规则组合一键启用，并按需开启公共加密 DNS 测速优选与内网域名（如 `nas.lan`）。
   - **设备管理**：进入「联网设备」，可为单台设备设置限速、临时暂停上网，或为游戏主机指定纯净直连。
   - **实用工具与分流**：网络唤醒（WOL）、SideStore 局域网续签、IPv6 端口放行、自定义流量分流与 AI MCP 均为独立开关，按需开启即可。

---

## 日常维护与还原原厂

所有维护与恢复操作均可在 `ZTEPlus 工具箱`（`ZTEPlus-Tool`）中一键完成：

| 常见场景 | 操作方式 |
| :--- | :--- |
| **忘记控制台密码** | 打开 `ZTEPlus-Tool` → 点击顶部 **「重置面板密码」**，即可重设新密码或清空后重新设置 |
| **升级 ZTEPlus** | 在 Web 控制台「系统与维护」上传新版 `zteplus.xz`（自动校验 Ed25519 签名），或用工具箱一键保留配置修复升级 |
| **标准卸载（保留 SSH）** | 打开 `ZTEPlus-Tool` →「高级工具」→ **卸载 ZTEPlus**：立即清理运行规则并恢复原厂直连，保留 SSH 救援入口 |
| **彻底还原原厂** | 打开 `ZTEPlus-Tool` →「高级工具」→ **彻底还原原厂**：移除 ZTEPlus 与 SSH 插件、关闭 Telnet（默认保留宽带与 Wi-Fi，可选导入纯净原厂 `config.bin` 覆盖网络设置） |

<details>
<summary><b>进阶方式：使用 Python 命令行安装与还原（零第三方 pip 依赖）</b></summary>

仅需 Python 3.10+，完整参数与排错说明详见 [`docs/INSTALL-AND-RESTORE.md`](docs/INSTALL-AND-RESTORE.md)：

```powershell
$env:ROUTER_PW = "<路由器原厂管理密码>"

# 1. 备份与体检（SSH 就绪后）
python tools/backup.py --label baseline
python tools/verify_backup.py --dir backups/baseline --live
python tools/health_check.py --live

# 2. 部署到路由器
python tools/zteplus_setup.py install --daemon dist/zteplus.xz --core-xz dist/meow-rs.xz

# 3. 卸载 ZTEPlus（默认保留 SSH 救援入口）
python tools/zteplus_setup.py restore-stock

# 4. 完整回退原厂（移除 SSH / 关闭 Telnet，并提示恢复 config.bin）
python tools/zteplus_setup.py restore-stock --tier full --confirm-full-stock --restore-config-bin
```

</details>

---

## 本地体验与开发

手头没有真机也可以在本地一键启动内置模拟路由器，直接预览完整 Web 控制台：

```bash
cd web && npm ci && npm run build
cd ../src/zteplus && go run . --dev-mock --listen 127.0.0.1:9099
# 浏览器访问 http://127.0.0.1:9099 （模拟环境默认密码：zteplus-dev-mock）
```

<details>
<summary><b>项目结构、全套测试与交叉编译说明</b></summary>

```text
.
├── src/zteplus/        # 路由器端 Go 控制面（纯标准库零依赖，内嵌 web/dist/）
├── web/                # Preact + Vite 离线 Web 控制台
├── companion/          # 可独立使用的四端工具箱 ZTEPlus-Tool（Windows / macOS / Linux / Android）
├── tools/              # 零依赖 Python 维护恢复脚本与 meow-rs 构建脚本
├── plugins/            # .cpk 扩展插件模板
├── skills/             # AI 运维技能文档（skills/zteplus-router/SKILL.md）
├── AGENTS.md           # AI 编程助手协作与新机型适配规范
├── docs/               # 安装恢复、机型适配规范、架构设计、API 契约与版本说明
└── .github/workflows/  # CI 验证与全平台自动发布流水线
```

```bash
# 运行全部自动化检查与测试
cd src/zteplus && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd ../companion && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd ../web && npm test && npm run build
cd .. && python -m unittest discover -s tools
```

交叉编译与可复现构建详见 [`SOURCE-OFFER.md`](SOURCE-OFFER.md) 与 [`companion/README.md`](companion/README.md)；参与开发与提交新机型适配请查阅 [`CONTRIBUTING.md`](CONTRIBUTING.md) 与 [`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md)。

</details>

---

## 文档与开源合规

| 分类 | 文档入口 |
| :--- | :--- |
| **工具箱与安装** | [`安装与恢复指南`](docs/INSTALL-AND-RESTORE.md) · [`ZTEPlus 工具箱说明`](companion/README.md) · [`工具箱架构设计`](docs/COMPANION-ARCHITECTURE.md) |
| **适配与贡献** | [`机型适配 PR 规范`](docs/DEVICE-ADAPTATION.md) · [`AI 适配规范 (AGENTS.md)`](AGENTS.md) · [`贡献指南`](CONTRIBUTING.md) · [`兼容与硬件说明`](docs/COMPATIBILITY.md) |
| **架构与接口** | [`总体架构设计`](docs/ARCHITECTURE-DESIGN.md) · [`API 与 MCP 契约`](docs/API-CONTRACT.md) · [`插件开发规范`](docs/PLUGIN-DESIGN.md) |
| **版本与合规** | [`v1.0.0 发布说明`](docs/versions/v1.0.0.md) · [`项目路线图`](docs/ROADMAP.md) · [`可复现构建`](SOURCE-OFFER.md) · [`第三方声明`](THIRD_PARTY_NOTICES.md) · [`GPL-3.0 协议`](LICENSE) |

---

## 致谢与上游项目

本项目离不开以下优秀开源项目与社区研究（完整版本、锁定提交与许可证全文见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) 与 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)）：

- **[`meow-rs`](https://github.com/meow-rs/meow-rs)**（Rust · MIT）：默认轻量流量分流核心，由发版 CI 从上游锁定提交自动交叉编译（不直接复制源码入仓）。
- **[`Dropbear`](https://github.com/mkj/dropbear)**（C · MIT-style）：`ZTEPlus-Tool` 内嵌的轻量 SSH 服务端运行时，实现离线一键固化公钥 SSH。
- **[`Preact`](https://github.com/preactjs/preact)** & **[`Vite`](https://github.com/vitejs/vite)**（MIT）：构建零外链轻量离线 Web 控制台。
- **[`MetaCubeX/meta-rules-dat`](https://github.com/MetaCubeX/meta-rules-dat)** & **[`mihomo`](https://github.com/MetaCubeX/mihomo)**（GPL-3.0）：`.mrs` 紧凑规则格式与备选核心驱动支持。
- **[`mkst/zte-config-utility`](https://github.com/mkst/zte-config-utility)** 与中兴路由器开源社区：Type-4 `config.bin` 配置容器格式与机型适配研究参考。

---

## 声明

- 本项目以 **GNU GPL v3.0**（[`LICENSE`](LICENSE)）开源发布，为非商业独立社区项目，与中兴通讯（ZTE）无任何官方关联。
- 本项目仅面向个人局域网网络管理、DNS 优选、自定义流量分流与嵌入式系统技术研究。
- 请在遵守当地法律法规的前提下使用，操作前务必先完成原厂 `config.bin` 冷备；设备改动与使用风险由使用者自行承担。
