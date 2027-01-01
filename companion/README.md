# ZTEPlus 工具箱（`ZTEPlus-Tool`）

轻量、跨平台、**可完全独立使用**的中兴原厂路由器一键工具箱（**Windows / macOS / Linux / Android / iOS**）。
单一纯 Go 共享核心（`companion/core`）+ 单一内嵌响应式本地界面（`companion/core/localui`）+ 薄平台壳，单文件约 **8 MiB**，零外部 CLI 进程依赖，全部离线可测。

> **无需安装 ZTEPlus 也可单独使用**：即使只想要原厂 `config.bin` 安全冷备、开启 LAN Telnet、固化永久公钥 SSH 或关闭 4 项后台静默升级，也可以直接下载 `ZTEPlus-Tool` 独立完成，ZTEPlus Web 控制台完全是可选项。
>
> **现行实测机型**：**中兴巡天 BE5100（ZXSLC SR7100，固件 `V1.0.0.4B8.8000+`）**、**中兴巡天 BE5100 Pro+（ZXSLC SR7110，固件 `V1.0.0.4B8.8000+`）**、**中兴晴天 BE5100 Pro+（ZXSLC SR7115，共享底板 `E3710P`，固件 `V1.0.0.4B8.8000+`）**、**中兴巡天 BE3600 Pro（ZXSLC SR7011，固件 `V1.0.0.2B4.8000+`，`Tier 2 紧凑档 · 256M`）**、**中兴问天 BE6800 Pro+（ZXSLC SR7310，固件 `V1.0.0.4B8.8000+`）**、**中兴问天 BE7200 Pro+（ZXSLC SR7410，固件 `V1.0.0.7B4.8000+`）**、**中兴星云 MAX（ZXSLC SR1010，固件 `V1.0.0.2B7.8000+`）**、**中兴巡天 AX3000（ZXHN E2631，固件 `V1.0.0.7B6.8000` / `V1.0.0.8B8.8000`，`ZTEPlus-Lite (Beta)`）**、**中兴巡天 AX3000 Pro+（ZXSLC SR6110，固件 `V1.0.0.5B7.8000+`，`ZTEPlus-Lite ARM64 Beta`）**、**中兴巡天青春版 AX1500（ZXSLC SR6001_T，固件 `V1.0.0.4B3.8000+`，Tier 1 仅基础工具箱）**、**中兴巡天 AX3000T（ZXHN E2631_T，固件 `V1.0.0.8B6.8000+`，Tier 1 仅基础工具箱）**，以及 **中兴 AX5400 Pro+（ZXSLC SR6211，固件 `V1.0.0.7B6.8000+`，`ZTEPlus-Lite ARM64 Beta`）**（默认自动识别机型）。
> **问天 BE7200 Max**（[`ZXSLC SR7420`](../docs/devices/SR7420.md)，实测固件 `V1.0.0.2B4.8000`）请使用包含 `sr7420` 档案的工具箱。若旧版冷备显示为 BE7200 Pro+，请先重新识别并导出冷备。
> **其他中兴机型**：通过 `companion/core/ztecfg/profile.go` 的 `DeviceProfile` 扩展，无需改动工作流与 UI，欢迎按 [`docs/DEVICE-ADAPTATION.md`](../docs/DEVICE-ADAPTATION.md) 提交适配 PR。
> **iOS 自签安装**：提供未签名 `ZTEPlus-Tool-ios-arm64.ipa`（iOS 16+，支持 SideStore / AltStore / TrollStore 自签安装），不上架 App Store。

<table>
  <tr>
    <td width="75%" align="center" valign="top">
      <a href="../docs/assets/toolbox-desktop.png">
        <img src="../docs/assets/toolbox-desktop.png" alt="ZTEPlus 工具箱桌面端界面" width="100%" />
      </a>
      <br />
      <b>桌面端（Windows / macOS / Linux）</b>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="../docs/assets/toolbox-mobile.png">
        <img src="../docs/assets/toolbox-mobile.png" alt="ZTEPlus 工具箱 Android 手机端界面" width="100%" />
      </a>
      <br />
      <b>手机端（Android / iOS）</b>
    </td>
  </tr>
</table>

---

## 1. 它做什么

| 功能 | 可独立使用（不装 ZTEPlus） | 说明 |
|---|:-:|---|
| **体检** | ✅ | 探测 `:80` / `:23` / `:22` / `:9099`，读取型号、固件、`/Plugin` 剩余空间、NAND 坏块、4 项静默升级开关、`TelnetCfg`、`PluginInfo` 与相关进程 |
| **冷备、迁移包与软件内备份库** | ✅ | 导出 `config.bin` 并自动区分「纯净原厂」与「当前快照」；支持一键导出单份备份，以及「导出/导入迁移包 (.zip)」跨设备同步原厂备份与 ZTEPlus 专用私钥 |
| **Telnet 开关** | ✅ | SSH 可用时走 `sendcmd` 即时生效；否则自动备份 → 改写 → 往返校验 → 原厂 Web 导入配置 → 等待重启，开启时会一次性显示随机生成的临时 Telnet 密码（不写入日志或本机档案） |
| **一键固化 SSH 与多设备公钥** | ✅ | 沿用或生成本机专属 Ed25519 密钥，内置 MIT **Dropbear 2026.94** 运行时；多设备接入已装路由器自动走极速通道追加公钥，支持查看/撤销路由器已授权公钥，一键复制 `ssh -i ...` 命令与写入 `~/.ssh/config` |
| **原厂自动升级** | ✅ | 可在 SSH 固化时自动关闭，也可随时单独关闭 4 项原厂后台静默升级开关 |
| **两档恢复原厂（含智能预检）** | ✅ | 执行前自动根据路由器实时状态生成执行计划（列出通道、是否需前置重启、跳过的步骤与预计耗时，已纯净原厂时直接跳过）；`standard` 卸载 ZTEPlus 并保留 SSH，`full` 额外移除 `ssh32`、关闭 Telnet（默认保留宽带与 Wi-Fi，可选导入纯净原厂 `config.bin` 覆盖网络设置） |
| **可选安装 ZTEPlus、关于页与多端验签自更新** | 可选 | 固件 / 坏块 / 闪存预算三重门禁，支持国内 GitHub Releases 加速镜像自动回退（强制校验 Ed25519 签名与 SHA-256）；对 `lite_beta` 机型自动切换至隔离的 **`ZTEPlus-Lite (Beta)`** 安装流程；顶栏内置「关于」页（GitHub 主页 / 作者主页 / 项目主页 / 自动更新开关与检查）；桌面端支持**一键原地验签更新并重启**（绕开 macOS/Windows 二次下载授权弹窗），Android 端支持 **App 内验签下载并唤起系统安装器一键覆盖更新**，均带实时下载进度条与弹窗内更新日志预览 |
| **脱敏排障报告与网关探测** | ✅ | 启动时自动探测默认网关并排查 VPN/代理/网段冲突；反馈摘要包含版本、通道状态、环境标记及最近一次失败任务的脱敏步骤轨迹与错误分类（自动抹除 IP、MAC、密码、密钥与本机路径，不读取备份文件），预览后自行复制 |
| **重置面板密码** | 可选 | 完整版忘记 `:9099` 面板密码或登录被锁定时，支持免配置经 SSH 热重置或清空密码并清除现有会话；**ZTEPlus-Lite (Beta)** 不支持单独热重置，忘记密码请通过工具箱勾选「重置为默认配置」修复重装 |
| **网络与插件救援** | 完整版与 Lite 2.0 | 通过已有 SSH 恢复直连、查询、停用、撤权、回退或删除插件。单项管理需要主程序响应 |
| **AI 调试与 MCP 桥接** | 可选 | 桌面版 `ctl` 和 `mcp` 仅访问路由器已授权的能力。原有六个本机 AI 操作已停用，旧自动化须改用工具箱手动操作。 |

---

## 2. 目录结构

```text
companion/
├── go.mod                        # 独立模块 module zteplus-companion（仅依赖 golang.org/x/crypto）
├── core/
│   ├── ztecfg/                   # Type-4 config.bin 编解码、多机型 DeviceProfile 密钥表、TelnetCfg/PortControl 补丁、往返校验
│   ├── webclient/                # 原厂 Web HTTP 客户端（加盐 SHA-256 登录、导出/导入配置、重启等待）
│   ├── webadapter/               # webclient → workflow.WebAPI 适配器
│   ├── telnet/                   # 纯 Go RFC 854 Telnet（IAC 协商、登录、哨兵命令执行、base64 上传）
│   ├── sshclient/                # 纯 Go SSH（Ed25519 生成、双用户名回退、原子上传 + sha256sum 校验）
│   ├── shell/                    # 共享 ShellTransport 接口
│   ├── workflow/                 # 幂等工作流状态机 + 内嵌资产（assets/：dropbear.gz、dropbear-arm5.xz、dropbear-arm64.xz、init.sh、watchdog、ca-certificates.crt）
│   ├── localui/                  # 全平台共享本地 HTTP/SSE 服务、加密档案库、文件上传/备份下载与 HostHooks
│   │   └── ui/                   # go:embed 零外链响应式中文界面（适配桌面与 390px 手机竖屏）
│   ├── mcpclient/                # Streamable HTTP MCP 客户端、ai-profile.json (0600) 凭据解析与 Stdio JSON-RPC 2.0 桥接
│   └── mobile/                   # 移动端共享门面（StartLocalUI 本地界面桥接 + JSON Manager API）
├── cmd/zteplus-tool/             # Windows / macOS / Linux 薄桌面入口（--app= 独立窗口 + --cli + AI ctl / mcp 桥接）
├── cmd/zteplus-ios-core/         # iOS c-archive C ABI 导出入口（编译为 ZTEPlusCore.xcframework）
├── android/                      # 薄 Kotlin / Gradle Android 壳（WebView + WifiNetworkBinder + ForegroundService + SAF）
├── ios/                          # 薄 SwiftUI / WKWebView iOS 壳（XcodeGen + 本地 SwiftPM 策略包，无个人签名绑定）
└── scripts/
    ├── package-macos-app.sh      # 将 macOS 二进制打包为启动包（启动脚本 .command + 使用说明.txt + zteplus-tool）
    ├── build-android.sh          # 本地与 CI 通用：gomobile bind (.aar) + Gradle APK + .sha256
    └── build-ios.sh              # 本地与 CI 通用：Go c-archive (.xcframework) + XcodeGen + 未签名 IPA + .sha256
```

---

## 3. 各平台下载与使用

### 3.1 发行产物一览（GitHub Releases）

| 平台 | 支持系统版本 | 架构 | Release 产物（哈希汇总于 `SHA256SUMS.txt`） | 说明 |
|---|---|---|---|---|
| **Windows** | **Windows 10 (1607+) / Windows 11**（不支持 Win7/8） | x86_64 | `ZTEPlus-Tool-windows-amd64.exe` | 单文件绿色版，双击即用 |
| **macOS** | **macOS 12 (Monterey) 及以上**（含 13–15 / 26 / 27） | Apple Silicon (`arm64`) | `ZTEPlus-Tool-darwin-arm64.zip` | 内含 `启动 ZTEPlus 工具箱.command` + `使用说明.txt` + `zteplus-tool` |
| **macOS** | **macOS 12 (Monterey) 及以上**（含 13–15 / 26 / 27） | Intel (`amd64`) | `ZTEPlus-Tool-darwin-amd64.zip` | 内含 `启动 ZTEPlus 工具箱.command` + `使用说明.txt` + `zteplus-tool` |
| **Linux** | **Linux Kernel 3.2+**（任意发行版，不含 WSL 1） | x86_64 | `ZTEPlus-Tool-linux-amd64` | 静态二进制（`CGO_ENABLED=0`） |
| **Linux** | **Linux Kernel 3.2+**（任意发行版，不含 WSL 1） | ARM64 | `ZTEPlus-Tool-linux-arm64` | 静态二进制（`CGO_ENABLED=0`） |
| **Android** | **Android 8.0+（API 26–35+）** | ARM64 (`arm64-v8a`) | `ZTEPlus-Tool-android-arm64.apk` | 64 位侧载 APK，内嵌 `zteplus.aar` |
| **iOS** | **iOS 16.0+**（iPhone / iPad） | ARM64 (`arm64`) | `ZTEPlus-Tool-ios-arm64.ipa` | 未签名 IPA（SideStore / AltStore / TrollStore 自签安装），内嵌 `ZTEPlusCore.xcframework` |

### 3.2 桌面端图形界面（Windows / macOS / Linux）

桌面端采用**独立应用窗口模式（`--app=`）**：双击运行后，程序在 `127.0.0.1:<随机端口>` 启动一次性令牌保护的本地界面，优先通过系统已安装的 Edge / Chrome / Chromium 以无地址栏独立窗口打开，未检测到支持 `--app=` 的浏览器时自动回退到系统默认浏览器（Safari / Firefox / 系统默认）。

- **Windows**：双击 `ZTEPlus-Tool-windows-amd64.exe` 即可运行，无需 Python、Node 或管理员 UAC 权限；首次弹出蓝色 Windows SmartScreen（"Windows 已保护你的电脑"）时点 **「更多信息 → 仍要运行」** 即可。后续升级可直接在工具箱点击 **「一键更新工具箱」** 原地验签替换并重启，不再触发二次下载拦截。
- **macOS（macOS 12+，启动脚本 + 裸二进制，支持免重复授权原地升级）**：
  解压得到 `ZTEPlus-Tool-macOS/` 文件夹，直接双击 **`启动 ZTEPlus 工具箱.command`**（旁附 `使用说明.txt`）：
  - 解压前在下载目录执行 `shasum -a 256 ZTEPlus-Tool-darwin-arm64.zip`，Intel 机型将文件名改为 `ZTEPlus-Tool-darwin-amd64.zip`。将结果与同一发行版 `SHA256SUMS.txt` 内对应压缩包的摘要逐字核对。若首次启动时系统提示无法验证开发者，先确认来源和摘要可信，再按照包内使用说明处理系统授权。
  - **一次授权、后续自动原地升级**：以后工具箱检测到新版本时，直接点击页面顶部 **「一键更新工具箱」**，由已授权进程直接下载并经 Ed25519 + SHA-256 强验签后原子替换 `zteplus-tool` 并原窗口重启，不附加 `com.apple.quarantine`，**无需每次更新重新授权**；
  - 如习惯纯终端，也可核验摘要后直接运行 `./zteplus-tool`；
  - 如 macOS 提示“允许访问本地网络上的设备”，请点击**允许**（用于连接 `192.168.5.1`）；
  - 使用完毕后直接**关闭终端窗口**（或按 `Ctrl+C`）即可停止本机服务，绝不残留后台进程；
  - 也可在终端直接调用裸二进制执行 CLI / MCP：`./zteplus-tool --cli inspect`。
- **Linux**：
  ```bash
  chmod +x ZTEPlus-Tool-linux-amd64
  ./ZTEPlus-Tool-linux-amd64
  ```
  极简桌面若未安装 `zenity` 等原生文件选择对话框，前端会自动通过浏览器 `<input type="file">` 上传（`POST /api/upload`）并提供「下载备份」（`GET /api/backups/download`），无需额外依赖。

**备份、密钥和本机配置的保存位置**

| 平台 | 备份与 SSH 私钥目录（`WorkDir`） | 加密配置档案（`ProfileDir`） | 加密方式 |
|---|---|---|---|
| **Windows** | `文档\ZTEPlus` | `%LOCALAPPDATA%\ZTEPlus-Tool` | Windows DPAPI（绑定当前用户） |
| **macOS** | `~/Documents/ZTEPlus` | `~/Library/Application Support/ZTEPlus-Tool` | AES-256-GCM（`0600` 本机密钥） |
| **Linux** | `~/Documents/ZTEPlus`（无 `Documents` 时为 `~/ZTEPlus`） | `~/.config/ZTEPlus-Tool` | AES-256-GCM（`0600` 本机密钥） |
| **Android** | 应用外部私有目录 `.../files/ZTEPlus` | `noBackupFilesDir/ZTEPlus-Tool`（不进入云备份） | AES-256-GCM（应用沙箱 `0600` 密钥） |
| **iOS** | 应用内部 `Application Support/ZTEPlus` | `Application Support/ZTEPlus-Tool`（已标记不进入 iCloud 备份） | AES-256-GCM（应用沙箱 `0600` 密钥） |

#### 恢复前如何看备份库

**文件已校验** 表示本机清单列出了 `config.bin`，且文件大小和摘要通过核对。**纯净原厂** 描述保存时的配置状态。两项都不能单独证明备份适用于当前设备。

旧清单可能没有记录固件。工具箱会在备份库和恢复确认时提示，单独的设备信息文件只能提供线索。保留原始冷备，连回设备后重新检测，另存当前配置。已经安装扩展的设备通常只能新增当前快照，请勿用它覆盖早期的纯净冷备。换机、固件变化或备份来源不明时，先核实恢复范围。

升级时工具箱保留可回退的旧程序。常规压缩包需要复制旧版时会额外核对空间，SR7011 的直接可执行文件布局无法确认回退硬链接时会停止替换。自动补齐缺失配置会保留已有的独立过滤规则。主动选择重置仍会按重置范围处理。

#### 手机或电脑中断后如何继续

未连上路由器或后台任务还在运行时，仍可点击工具箱顶部的 **离线恢复与说明**。说明随程序保存在本机。重启一般需要 1–2 分钟，请勿断电或重复提交。在手机设置中重新连回原路由器的 Wi-Fi，即使系统提示无法上网也请保持连接。如果之前导入过冷备，管理地址和 Wi-Fi 名称可能已恢复为备份时的设置。

**Android 卸载或清除应用数据会删除应用内的备份、密钥与待核对记录。** 提前在备份库中点击 **导出 (.zip)**（包含 `config.bin` 与同机身份清单，重装后可通过 **导入迁移包** 完整恢复），或点击 **导出迁移包** 一并另存私钥与原厂备份；**原厂 .bin** 仅用于直接在中兴原厂管理页面导入。备份和含私钥的迁移包切勿公开分享。

1. 在原来的工具箱应用中连回路由器。若后台任务还在运行，先等它结束。看到 **重连核对** 时，请先核对机型、当前固件、SSH 实际登录结果、临时通道和面板状态。端口可达只说明服务有响应，端口未连通也不能证明已恢复原厂。
2. 工具箱会用本次登录取得的设备标识或 SSH 主机指纹，与上次操作前的记录对照。仅有相同地址和机型时无法确认同一台设备。遇到换机、指纹变化或身份不明，请独立核实设备，避免直接重新信任指纹或重复提交。
3. 确认当前状态后，选择 **已核对，结束旧任务记录**。这一步只清除本机记录。若之前安装中断，设备与固件一致、SSH 已实际登录、面板端口未连通且未发现安装目录和自启登记，可点击 **前往面板安装设置**。该入口关闭自动重配 SSH、强制换钥和重置面板配置，核对后需手动点击安装。恢复操作仍需重新预览和确认。
4. 若固件与原记录或已校验备份不同，先复核重启自启、SSH 和面板。保留旧冷备，通过 **前往备份配置** 手动建立新固件备份。已改动的设备会保存当前配置快照，请保留最初的纯净原厂冷备。重新核验原厂设置授权，在面板复查插件授权。

桌面与 Android 图形界面为 SSH、Telnet、自动升级开关、面板安装或更新、两档恢复、原厂设置授权及撤销共用一条待核对记录。工具箱在 `ProfileDir/pending-operation.json` 保存动作类别、随机数和身份摘要，不记录密码、私钥、原始设备标识或操作参数。只有界面收到完整成功结果并确认回执才自动结束记录。若进程中断、操作失败、恢复只完成一部分或回执丢失，工具箱会拦截这些操作的再次提交，仍允许检测、备份和插件救援。首次连接的自动备份会在待核对或检测到固件变化时暂停。此记录只属于当前本机应用数据，不会在其他电脑、CLI 或 MCP 间同步。

在 `companion/` 运行 `go test -count=1 -run 'TestReconnect|TestAppJSRestore' ./core/localui` 可回放中断与恢复路径。界面用例需要 Node.js，使用内存中的模拟响应和页面元素执行内嵌脚本。Android 的系统文件另存、切后台和 Wi-Fi 绑定行为仍需真机复核。

### 3.3 桌面端命令行参数与 `--cli` 模式

通用启动参数（GUI 与 CLI 均适用）：

```text
--listen 127.0.0.1:0   本地界面监听地址（仅允许回环地址；--addr 为等价别名）
--work-dir <路径>       覆盖默认备份与密钥目录（GUI 与 CLI 模式均生效）
--browser              强制在常规浏览器标签页打开，不使用 --app= 独立窗口
--no-open              启动本地服务但不自动拉起窗口或浏览器
--cli                  进入无头命令行模式（不启动 HTTP 服务）
--version              打印版本号与目标架构
```

命令行子命令示例：

```bash
# 只读体检
ZTEPlus-Tool --cli inspect --host 192.168.5.1 --password '原厂密码'

# 冷备
ZTEPlus-Tool --cli backup --password '原厂密码' --work-dir ./zteplus-work

# 开启 / 关闭 LAN Telnet（无 SSH 走 config.bin 配置导入路径开启时，会一次性显示随机生成的临时 Telnet 密码，不落盘日志）
ZTEPlus-Tool --cli telnet --enable=true  --password '原厂密码'
ZTEPlus-Tool --cli telnet --enable=false

# 一键固化 SSH（已内置 Dropbear 2026.94，无需指定 --dropbear；--force-key 可重新生成新密钥）
ZTEPlus-Tool --cli ssh --password '原厂密码' --keep-telnet=false

# BE3600 Pro（SR7011）若已安装原厂网易 UU 加速器，可显式启用 Beta 链式共存（默认只读保护不覆盖）
ZTEPlus-Tool --cli ssh --password '原厂密码' --chain-stock-uu

# 单独关闭原厂 4 项静默升级开关
ZTEPlus-Tool --cli lock-upgrade

# 重置 ZTEPlus 面板密码（完整版支持免配置 SSH 热重置；Lite 版请通过工具箱勾选「重置为默认配置」修复重装）
ZTEPlus-Tool --cli reset-panel-password --panel-password '新面板密码'

# 安装 ZTEPlus（本地包或 GitHub Releases 清单）
ZTEPlus-Tool --cli install --zteplus-xz dist/zteplus.xz
ZTEPlus-Tool --cli install --manifest https://github.com/…/releases/download/v1.0.0/manifest.json

# 恢复
ZTEPlus-Tool --cli restore --tier standard
ZTEPlus-Tool --cli restore --tier full --confirm-full \
  --restore-config backups/20261216-120000-stock/config.bin --password '原厂密码'

# 只生成密钥 / 列出机型
ZTEPlus-Tool --cli keygen --ssh-key keys/zteplus_ed25519
ZTEPlus-Tool --cli profiles
```

追加 `--json` 可将每条进度事件与最终结果以 JSON 输出，便于脚本集成。

#### 网络与插件救援

在连接页或工作台展开「网络与插件救援」。先核对保存的路由器地址和 SSH 密钥。Lite 用户请选对机型。已有 SSH 可用时，救援无需先登录原厂 Web，也不用配置 AI。SSH 也不可用时先检查局域网连接和原厂管理页，避免直接恢复出厂。

1. **先查询状态。** 进程退出、近期失败次数和插件自报异常分开显示。即使插件报告异常，也不能据此认定断网原因。可先停用一项后对比。停用保留数据并禁止自启。撤权同时清除授权。
2. **断网时恢复原厂直连。** 此操作停止增强，过滤和设备暂停会暂时失效。保留 SSH、设置和插件数据。工具箱核对进程、网络规则和下次启动标记，无法确认的部分单独提示。请再用终端设备确认宽带可用。
3. **重新启动主程序。** 此操作需要直连保护和插件禁启标记，会重新加载网络设置。若上次安装未完成或主程序无法启动，请选择保留设置修复安装。
4. **仅恢复插件管理。** 清除原有插件授权，插件保持停用。完整版自动化恢复调度。按需回退到可验证的上一版及当时的配置，或删除选中插件的程序、配置与历史版本。试用中请先结束试用并重新核对当前状态。在面板中重新授权后才可启用。

命令行保留三项全局操作。Lite 使用 `--profile e2631`、`--profile e2633`、`--profile sr6105`、`--profile sr6110` 或 `--profile sr6211`。

| 操作 | 命令 |
| --- | --- |
| 仅查询状态 | `zteplus-tool --cli plugins-status --host <路由器地址>` |
| 紧急停用全部插件 | `zteplus-tool --cli plugins-disable-all --host <路由器地址>` |
| 仅恢复插件管理 | `zteplus-tool --cli plugins-recover --host <路由器地址>` |

命令可沿用 `--ssh-key` 和 `--ssh-user`。完整版通过本机 Unix 控制通道使用 `GET /plugins`、`POST /plugins/disable-all`、`POST /plugins/recover` 与 `POST /plugins/rescue`。Lite 通过本机单槽管理通道处理。单项操作携带当前插件标识和状态版本，目标变化时请重新查询。

控制通道明确不可用且主程序已停时，紧急停用可为标准安装写入配置旁的 `.plugins-disabled`。标记只说明兼容版本下次启动时跳过插件。主程序直连保护由 `.direct` 单独记录。请勿手动移除标记。超时后先查询，避免重复提交。工具箱不会离线修改插件登记、安装 SSH、尝试 Telnet 或重启路由器。

### 3.4 AI 调试命令行（`ctl`）与 MCP Stdio 桥接（`mcp`）

桌面端同一二进制内置纯 Go MCP 客户端（`companion/core/mcpclient`），通过局域网 Bearer 令牌直连路由器原生 Streamable HTTP 端点 `/api/v1/mcp`（先在路由器 Web UI 左侧「**管理 → AI 与 MCP**」开启开关并生成令牌，或访问 `/ai`、`/mcp` 直达）。

配置解析优先级为：`--url` / `--token` 参数 > 环境变量 `ZTEPLUS_URL` / `ZTEPLUS_AI_TOKEN` > 本机 `<ProfileDir>/ai-profile.json`（`0600` 权限）> 默认地址 `http://192.168.5.1:9099/api/v1/mcp`。

```bash
# 1) 校验并保存路由器地址与 AI Bearer 令牌（支持 --compact 单行 JSON 输出）
ZTEPlus-Tool ctl login --url http://192.168.5.1:9099 --token '<AI_TOKEN>'

# 2) 常用只读诊断子命令（均直接调用路由器对应 MCP 工具）
ZTEPlus-Tool ctl tools                     # 列出路由器当前启用的工具（受分工具/分组与读写开关控制）
ZTEPlus-Tool ctl status                    # 运行概览（可选 --security --vendors）
ZTEPlus-Tool ctl doctor                    # 一键健康体检
ZTEPlus-Tool ctl dns-logs --domain example.com --errors-only
ZTEPlus-Tool ctl adblock-lookup ads.example.com
ZTEPlus-Tool ctl probe example.com --mode direct --http-head
ZTEPlus-Tool ctl capture --iface br0 --duration 5 --port 53
ZTEPlus-Tool ctl logs --source daemon --lines 100
ZTEPlus-Tool ctl iptables --conntrack
ZTEPlus-Tool ctl export --out router-snapshot.json

# 3) 通用工具调用（支持路由器全部内置与插件 MCP 工具，写入类如 config_push 默认 dry_run: true）
ZTEPlus-Tool ctl call adblock_status '{}'
ZTEPlus-Tool ctl call config_push --args-file patch.json

# 4) 清除本地保存的 AI 凭据
ZTEPlus-Tool ctl logout

# 5) 为仅支持 Stdio 的 MCP 客户端提供 JSON-RPC 2.0 桥接
#    仅转接路由器 MCP。路由器离线时，打开图形界面恢复直连。
ZTEPlus-Tool mcp
```

支持原生 Streamable HTTP 的客户端（如 Claude Code、Codex、Antigravity 等）也可直接在路由器 Web UI「**管理 → AI 与 MCP**」的 5 标签页配置向导（`通用 mcp.json` / `Claude Code` / `Codex` / `Antigravity` / `CLI / Stdio`）中一键复制接入配置，并搭配 [`skills/zteplus-router/SKILL.md`](../skills/zteplus-router/SKILL.md) 运维技能手册使用。

### 3.5 Android 客户端（`companion/android`）

安装 `ZTEPlus-Tool-android-arm64.apk`（Android 8.0 / API 26+，ARM64）后，手机连接路由器 Wi-Fi 即可使用与桌面端完全一致的中文向导界面。薄 Kotlin 壳额外解决了 4 个移动端关键问题：

1. **强制 Wi-Fi 进程绑定（`WifiNetworkBinder`）**：通过 `ConnectivityManager.NetworkCallback` 请求 `TRANSPORT_WIFI` 且显式移除 `NET_CAPABILITY_INTERNET` 约束，并调用 `bindProcessToNetwork(network)`。即使手机开启 5G 移动数据、且原厂刚重置的路由器**尚未联网**，Go 核心依然可以稳定直连 `192.168.5.1`。
2. **前台保活服务（`CompanionService`）**：以 `foregroundServiceType="dataSync"` 运行内嵌 Go 服务（`Mobile.startLocalUI`），通过 `ActivityListener.onActivity(busy, summary)` 实时更新常驻通知栏进度，防止刷写 `config.bin` 或固化 SSH 过程中被系统省电策略杀掉；通知栏提供显式退出按钮以便安全停服。
3. **SAF 文件选择与备份导出（`MainActivity`）**：
   - `WebView` 的 `onShowFileChooser` 接入 `ActivityResultContracts.OpenDocument`，可直接从手机本地/云盘选择 `zteplus.xz`、`config.bin`、`dropbear` 等离线文件上传到 `127.0.0.1` 的 `/api/upload`；
   - `DownloadListener` 接入 `ActivityResultContracts.CreateDocument`，将经会话令牌鉴权的 `/api/backups/download` 原厂冷备直接导出到「下载」目录或网盘，避免卸载 App 丢失冷备。
4. **严格导航隔离与配置持久化**：`WebView` 仅允许导航至 `127.0.0.1:<port>`，外链 `https://` 自动跳转系统浏览器；配置 `configChanges` 避免旋屏重建 WebView 中断 SSE 进度；`network_security_config.xml` 允许回环与局域网路由器明文 HTTP 通信；`profileDir` 位于 `noBackupFilesDir/ZTEPlus-Tool`，防止加密密钥进入 Android 云端自动备份。
5. **应用内验签覆盖更新（`FileProvider` + `APKInstaller`）**：检测到新版后点击「一键下载并更新 APK」，由 Go 核心走国内镜像下载并强制校验 Ed25519 签名、SHA-256 与 APK 结构后暂存至 `<workDir>/updates/`，再通过 `FileProvider` 唤起系统安装器覆盖安装（固定正式签名密钥，冷备、私钥与设置完整保留）。

---

## 4. 本地构建

### 4.1 前置依赖

- **桌面端**：仅需 Go **1.22+**（CI 使用与 `src/zteplus/go.mod` 一致的 Go 工具链）；零外部运行时依赖（无需 Python / Node / WebView2 / CGO）。
- **macOS `.zip` 打包**：Linux / WSL / macOS 环境下的 `bash`、`zip`、`unzip`。
- **Android APK**：Go 1.22+、JDK 17、Gradle **8.11.1**、Android SDK（API 35）与 NDK。

```bash
cd companion
go build ./...
go test ./...
```

### 4.2 桌面全平台交叉编译（Windows / macOS / Linux）

所有桌面目标均为 `CGO_ENABLED=0`，可在 Linux / WSL / macOS 一次全部交叉编译完成：

```bash
VERSION="1.0.0"
LDFLAGS="-s -w -X main.buildVersion=${VERSION}"
mkdir -p dist

# 1) Windows amd64
(cd companion && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" -o ../dist/ZTEPlus-Tool-windows-amd64.exe ./cmd/zteplus-tool)

# 2) macOS arm64 & amd64 (.zip containing launcher script + README + binary)
(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" -o /tmp/ZTEPlus-Tool-darwin-arm64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/ZTEPlus-Tool-darwin-arm64 dist/ZTEPlus-Tool-darwin-arm64.zip "${VERSION}" arm64

(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" -o /tmp/ZTEPlus-Tool-darwin-amd64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/ZTEPlus-Tool-darwin-amd64 dist/ZTEPlus-Tool-darwin-amd64.zip "${VERSION}" amd64

# 3) Linux amd64 & arm64
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" -o ../dist/ZTEPlus-Tool-linux-amd64 ./cmd/zteplus-tool)
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" -o ../dist/ZTEPlus-Tool-linux-arm64 ./cmd/zteplus-tool)
```

### 4.3 Android APK 本地构建（`companion/scripts/build-android.sh`）

需要临时调试包时，可在 GitHub Actions 的 **Release dry run** 选择候选分支，填写该分支历史中的完整 40 位提交 SHA，并勾选 **`retain_debug_apk`**。默认不留存。勾选后会重新构建 Android ARM64 调试包，在本次运行的 **Artifacts** 中保留 `android-debug-preview-<SHA>-<运行尝试次数>` 3 天。早于 Android 支持的提交跳过这一项。解压后核对文件名中的提交 SHA，再运行 `shasum -a 256 -c ZTEPlus-Tool-android-arm64-debug-<SHA>.apk.sha256`，将 `<SHA>` 替换为实际提交号。

应用版本名为 `0.0.0-preview-<SHA>`。调试包使用调试签名，与正式版共用应用 ID。请使用独立测试设备，不要为了安装预演包卸载存有冷备和私钥的正式版。该选项不会触发正式签名、发布或 OTA 更新。

脚本会自动检测 `ANDROID_HOME` / `ANDROID_SDK_ROOT` 与 NDK，安装并初始化 `gomobile` / `gobind`，临时解析 `golang.org/x/mobile/bind` 并在退出时自动还原 `companion/go.mod` 与 `companion/go.sum`（绝不污染 Git 工作区），然后编译 `companion/android/app/libs/zteplus.aar` 并调用 Gradle 输出 APK 与 `.sha256`：

```bash
# 未配置 keystore 时自动构建 debug APK
bash companion/scripts/build-android.sh dist/ZTEPlus-Tool-android-arm64.apk 1.0.0

# 配置正式签名密钥时自动构建 release APK
ANDROID_KEYSTORE_PATH=/path/to/zteplus-release.jks \
ANDROID_KEYSTORE_PASSWORD='...' \
ANDROID_KEY_ALIAS='zteplus' \
ANDROID_KEY_PASSWORD='...' \
  bash companion/scripts/build-android.sh dist/ZTEPlus-Tool-android-arm64.apk 1.0.0
```

脚本内部执行的 `gomobile` 绑定命令为：

```bash
gomobile bind \
  -target=android/arm64 \
  -androidapi 26 \
  -javapkg=io.zteplus.core \
  -ldflags "-s -w" \
  -o companion/android/app/libs/zteplus.aar \
  ./core/mobile
```

Kotlin 侧可直接导入 `io.zteplus.core.mobile.Mobile`、`LocalServer` 与 `ActivityListener`：

```kotlin
val server = Mobile.startLocalUI(workDir, profileDir, BuildConfig.VERSION_NAME, activityListener)
val url = server.url() // http://127.0.0.1:<port>/?token=<token>
```

### 4.4 iOS 未签名 IPA 本地构建（`companion/scripts/build-ios.sh`）

在配备 Xcode 与 `xcodegen` 的 macOS 上运行以下命令，即可通过标准 Go `GOOS=ios GOARCH=arm64 -buildmode=c-archive` 编译静态 `ZTEPlusCore.xcframework` 并输出未签名 IPA 与 `.sha256`（不含开发团队签名，适配 SideStore / AltStore / TrollStore 自签）：

```bash
bash companion/scripts/build-ios.sh dist/ZTEPlus-Tool-ios-arm64.ipa 2.3.5
```

如需同时打入模拟器 `arm64` 切片便于本地 Xcode 调试，可附加 `IOS_INCLUDE_SIMULATOR=1`。

---

## 5. GitHub Actions CI 与 Release Secrets 配置

### 5.1 CI 流水线（`.github/workflows/ci.yml`）

每次推送 `main` 或发起 PR 自动执行：

- `web`：前端单元测试、构建与体积预算门禁；
- `go`：路由器本体 `src/zteplus` 零第三方依赖检查、`gofmt`、`go vet`、`-race` 测试与静态 ARM64 交叉编译；
- `companion`：`gofmt`、`go vet`、`CGO_ENABLED=1 go test -race -count=1 ./...`，以及 `bash -n` / `shellcheck` 校验 `companion/scripts/*.sh`；
- `companion-desktop`：5 目标交叉编译矩阵（`windows/amd64`、`darwin/arm64`、`darwin/amd64`、`linux/amd64`、`linux/arm64`），并对两个 macOS 目标实际执行 `package-macos-app.sh` 校验启动包结构与可执行权限；
- `companion-android`：安装 JDK 17 + Gradle `8.11.1`，运行 `build-android.sh`（`debug` 模式）完整验证 `gomobile bind` + `gradle assembleDebug` 并确认 `companion/go.mod` / `go.sum` 无脏改动；
- `companion-ios`：在 macOS Runner 上运行 `build-ios.sh`，完整验证 Go `c-archive` 静态库、`ZTEPlusToolCore` 单元测试、XcodeGen 与未签名 IPA 打包校验；
- `tools`：Python 工具单元测试。

### 5.2 Release 流水线（`.github/workflows/release.yml`）与 Secrets

正式发布时，工作流共发布 14 个文件（路由器 ARM64 `zteplus.xz`、ARMv5 软浮点轻量守护 `zteplus-lite-arm5.xz`、ARM64 轻量守护 `zteplus-lite-arm64.xz`、`manifest.json` + `.sig`、许可证包、Windows / macOS arm64 & amd64 / Linux amd64 & arm64 共 5 个桌面 `ZTEPlus-Tool` 产物、Android ARM64 APK、iOS ARM64 未签名 IPA，以及覆盖其余 13 个文件的 `SHA256SUMS.txt`）。

仓库 **Settings → Secrets and variables → Actions** 可选配置以下 Secrets：

| Secret 名称 | 必填 | 用途 | 未配置时的降级行为 |
|---|---|---|---|
| `RELEASE_ED25519_PRIVATE_KEY` | 正式 tag 必填 | 为路由器 `zteplus.xz` 写入内嵌 80 字节 Ed25519 签名尾标并签名 `manifest.json` | 仅手动 `workflow_dispatch` 预览时跳过签名 |
| `ANDROID_KEYSTORE_B64` | 正式 tag 必填 | Base64 编码的 Android 正式签名 `.jks` / `.keystore` 文件（运行期解码至 `$RUNNER_TEMP` 并在 `if: always()` 步骤强制删除） | 仅手动 `workflow_dispatch` 预览时输出 `ZTEPlus-Tool-android-debug-preview.apk` |
| `ANDROID_KEYSTORE_PASSWORD` | 配了 B64 时必填 | Android Keystore 密码 | — |
| `ANDROID_KEY_ALIAS` | 配了 B64 时必填 | Android 签名密钥别名 | — |
| `ANDROID_KEY_PASSWORD` | 配了 B64 时必填 | Android 签名密钥密码 | — |

生成正式 Android 签名密钥并编码为 `ANDROID_KEYSTORE_B64`：

```bash
keytool -genkeypair -v \
  -keystore zteplus-release.jks \
  -alias zteplus \
  -keyalg RSA -keysize 2048 -validity 10000

# Linux / WSL
base64 -w 0 zteplus-release.jks > zteplus-release.jks.b64
# macOS
base64 -i zteplus-release.jks | tr -d '\n' > zteplus-release.jks.b64
```

将 `.b64` 内容填入 `ANDROID_KEYSTORE_B64`，同时设置其余 3 个密码/别名 Secret，本地妥善保管 `.jks` 且**切勿提交入库**。

---

## 6. dropbear 运行时与 `ZTEPlus-Lite (Beta)`（`lite_beta`）支持

`ZTEPlus-Tool` 已内置两套压缩后的 **MIT Dropbear 2026.94** 运行时，**零外置文件、离线开箱即用**：

1. **标准 `/Plugin` 机型（ARM64 固件族）**：内置 `core/workflow/assets/dropbear.gz`（约 102 KiB，自动补丁 `authorized_keys` 路径至 `/Plugin/ssh32/dbd`）。`SetupSSH` 按以下优先级解析运行时：
   - `--dropbear <路径>`（或界面中上传/选择的路径）指定的本地目录、ELF 单文件或 `.tar.gz`；
   - 程序目录 / 当前目录下的 `deploy/ssh32/`；
   - HTTPS 下载源（需 `DropbearURL` + `DropbearSHA256` 固定校验）；
   - **内置回退（默认）**：解压内嵌的 Dropbear 2026.94 运行时（`embedded:dropbear-2026.94`）。
2. **`lite_beta` 机型（如 `ZXHN E2631` ARMv5 与 `ZXSLC SR6110` / `ZXSLC SR6211` ARM64，自动识别 `support_tier: "lite_beta"`）**：
   - **Lite 持久 SSH**：按机型架构自动使用内置静态 32 位 ARMv5/v6 软浮点 `core/workflow/assets/dropbear-arm5.xz`（`E2631`，`132.2 KiB`）或静态 64 位 `aarch64-linux-musl` `core/workflow/assets/dropbear-arm64.xz`（`SR6110` / `SR6211`，`150 KiB`；亦可通过 `--dropbear` 指定本地 `.xz` 覆盖），在无宿主 `base64`/`md5sum` 的旧版 BusyBox `v1.17.2` Telnet 下自动回退至 `/lxc/lxclower/bin/busybox` 或临时 HTTP `curl` 拉取 / POSIX 八进制 `printf` 兜底，部署至 `/status/zteplus-lite/ssh/` 并以 `< 1 KiB` 文本挂钩 `/owdptsplugin/bin/owdpts/`（`bin/.version = 99.0.0` + `QDCfg.OwdptsplugindEnable = 1`）自启，锁定 4 项静默升级开关并关闭明文 Telnet；
   - **`ZTEPlus-Lite (Beta)` 安装**：按机型架构自动拉取或使用离线 `zteplus-lite-arm5.xz`（`e2631` / `e2633` / `sr6105`）或 `zteplus-lite-arm64.xz`（`sr6110` / `sr6211`）（CI 门禁 `≤ 1.65 MiB` / `1,730,150 B`，并在启动脚本与上传校验中严格校验 ELF32 ARM / ELF64 AArch64 头防止跨架构误刷），经 `/tmp` 内存暂存验证后单次写入 `/status/zteplus-lite/bin/`（`e2633` 为 `/tmpapp/permanent/zteplus-lite/bin/`，严守 `≥ 2.50 MiB` 写前与写后余量底线），提供双核解锁（`online=2, gomaxprocs=2`）、1970 无 RTC 启动时钟护栏、严格无 `'unsafe-inline'` CSP（拆分 `ui.html` / `app.js` / `app.css`）、`:1055` 加密 DoT DNS、旁路 Split-DNS（最长后缀匹配）、≤35,000 条内存态通用域名过滤（支持定时自动刷新）、在线局域网设备列表 + `bypass_macs` 单设备免劫持绕过、自定义 LAN Hosts、WOL、原厂 UU 安全暂停开关（仅切换 `QDCfg.QdUUplugindEnable`）与 `:9099` 离线控制台；**不含 AI MCP、原厂无线/FFE 调优，且无 `cgroups` 硬隔离**；
   - **两档零残留还原**：`standard` 免重启卸载 `ZTEPlus-Lite` 并清除全部受管防火墙链（含兼容清理历史旧版可能残留的链，`partial: false`），保留 Lite SSH；`full` 恢复 4 项静默升级开关与原厂 UU 状态，置 `OwdptsplugindEnable = 0`，移除 `/owdptsplugin/bin/owdpts` 与 `/status/zteplus-lite`，停止 Dropbear 并关闭 Telnet（可选同时导入纯净 `config.bin`）。详见 [`docs/devices/E2631.md`](../docs/devices/E2631.md)。
3. **精简 `BusyBox v1.17.2` + `QDCfg` 的 `aarch64` 紧凑档机型（已真机验证，如 `ZXSLC SR7011`）**：已内置纯静态 `aarch64-linux-musl` Dropbear 2026.94（`companion/core/workflow/assets/dropbear-arm64.xz`，`150 KiB`，可由 [`tools/build_dropbear_arm64.sh`](../tools/build_dropbear_arm64.sh) 复现；纯 LZMA2 + CRC32 XZ，无 `--arm64` BCJ 滤镜，适配无 `/lib/ld-linux.so.3` 的精简固件），配合 `QDCfg.QdUUplugindEnable` 自启钩子与 Layout 2 Direct-ELF 安装流，已完成全链路安装、离线冷启、高负载压测、云端 OTA 核查与两档零残留还原原厂验收。若路由器已安装原厂网易 UU 加速器（`/Plugin/uuplugin`），默认只读保护拒绝覆盖，也可在界面显式开启 **「与原厂 UU 加速器链式共存（Beta）」**（CLI `--chain-stock-uu`），原子备份原厂文件并链式拉起 SSH / ZTEPlus 与原厂 UU（彻底还原时自动恢复），详见 [`docs/devices/SR7011.md`](../docs/devices/SR7011.md)。

---

## 7. 安全红线

工具在代码层面强制执行以下约束（详见 [`docs/design/COMPANION-ARCHITECTURE.md`](../docs/design/COMPANION-ARCHITECTURE.md) §4）：

1. **先备份再写入** —— 涉及写 `/Plugin` 或改写 `config.bin` 的操作前必须完成并自校验原厂 `config.bin` 冷备（`ErrBackupRequired`）；已有 SSH 下的轻量 `sendcmd` 切换为例外，且修改升级开关前会持久化原值以供彻底还原恢复；
2. **往返校验防变砖** —— 重编码后必须解码回与修改后 XML 逐字节一致才允许上传；
3. **不碰原厂核心插件行** —— 绝不修改/删除 `uu` / `wanchen`；操作 `ssh32` / `zteplus` 前强制核对 `StartCMD`；
4. **闪存底线** —— 写入 `/Plugin` 前校验扣除后仍 `>= 2.5 MiB`（`2,621,440 B`）；
5. **先验 SSH 后关 Telnet** —— 新密钥登录验证失败时保留 Telnet 与已有 `ssh32`，绝不先关救援口；
6. **本地界面最小攻击面** —— 仅绑定 `127.0.0.1` 回环地址、一次性会话令牌（`X-ZTEPlus-Token` 头或 `HttpOnly; SameSite=Strict` Cookie）、`Host`/`Origin` 回环校验、严格 CSP；上传接口限流 10 MiB 并过滤路径穿越；备份下载严格限定在 `<workDir>/backups/` 内；
7. **多机型扩展点** —— `ztecfg.DeviceProfile` 注册表（新增机型适配见 [`docs/DEVICE-ADAPTATION.md`](../docs/DEVICE-ADAPTATION.md)）。

**零密钥泄漏**：所有事件、日志与错误都经过 `workflow.Redact`，`TS_UPwd`、`admin password`、`PRIVATE KEY`、`psk` 等标记后的值一律替换为 `***`。Telnet 口令只通过返回值交付一次，从不写入日志或事件。

---

## 8. 测试

全部 Go 测试 **100% 离线**：`httptest.Server`、进程内 SSH 服务器、模拟 TCP Telnet 服务器、`fakeShell` / `fakeWeb` 传输。**没有任何测试会连接真实路由器。**

```bash
cd companion
gofmt -l .                       # 必须为空
go vet ./...                     # 必须通过
CGO_ENABLED=1 go test -race -count=1 ./...
```

覆盖重点：

| 包 | 覆盖 |
|---|---|
| `core/ztecfg` | 真实 `config.bin` 夹具解码、`EncodeLike` 字节一致、往返校验、CRC/超限/篡改拒绝、`PortControl` 双表补丁、XML 转义、固件比较、Profile 注册表 |
| `core/webclient` | 加盐 SHA-256 登录、token/Cookie 传播、multipart 导出/导入帧、`IF_ERRORID != 0` 拒绝、重启等待、XML 解析 |
| `core/telnet` | IAC WILL/WONT/DO/DONT 协商、分包序列、登录成功/失败、哨兵退出码解析、超时/取消、base64 上传 + sha256 校验 |
| `core/sshclient` | 密钥生成/落盘/加载、公钥认证、用户名回退、错误密钥拒绝、host key 固定、`Run`、原子上传 + 校验、下载、取消 |
| `core/workflow` | 全部工作流与安全拒绝：闪存不足、坏块、旧固件、`StartCMD` 漂移、SSH 探测失败时拒绝关 Telnet、写入前必先备份、内嵌脚本与 `src/zteplus/scripts/` 字节一致 |
| `core/localui` | 令牌/Cookie/`Host`/`Origin` 校验、CSP、SSE 推送与历史回放、`/api/capabilities`、`/api/upload`（限额与路径穿越拒绝）、`/api/backups/download`（目录边界校验）、`OnActivityChange` 回调、加密档案持久化与 UI 零外链 |
| `core/mcpclient` | Streamable HTTP MCP 客户端握手/工具调用、凭据优先级与 `ai-profile.json`（`0600`）读写、Stdio JSON-RPC 2.0 桥接转发与错误处理 |
| `core/mobile` | `StartLocalUI` 生命周期 + `ActivityListener` + HTTP 连通性、`Manager` JSON 往返、回调投递、错误信封与并发安全 |
| `cmd/zteplus-tool` | `--app=` 启动器回退逻辑、`--cli` 全部子命令解析、`ctl` / `mcp` 子命令与参数校验 |

---

## 9. 已知限制

- **压缩字节一致性**：Go 的 `compress/flate` 与 zlib level-9 不保证逐位相同，因此重编码使用 `EncodeLike`——**未改动的分块原样复用原始压缩帧**，只有真正变化的块才重新压缩。未改动的容器重编码后与原始字节完全一致；改动过的容器以「解码回逐字节等于新 XML」作为放行条件。
- **导入 `config.bin` 会重启**：走原厂 Web 路径的 Telnet 切换与 `restore --restore-config` 都需要约 1–2 分钟重启窗口。
- **明文 Telnet 默认关闭**：`SetupSSH` 成功后默认关闭；调试时用 `--keep-telnet` 或 UI 勾选保留。
- **iOS 需自签安装**：iOS 版本仅分发未签名 IPA，需使用 SideStore / AltStore / TrollStore 等工具自签安装，不上架 App Store。

---

## 10. 许可与合规声明

与仓库根目录一致：GNU GPL v3.0。

- 本项目为独立开源社区项目，**非中兴（ZTE）官方软件**，仅聚焦已登记支持的中兴原厂固件零售机型（BE7200 Max / BE7200 Pro+ / BE6800 Pro+ / BE5100 Pro+ / 晴天 BE5100 Pro+ SR7115 / BE5100 / BE3600 Pro / 星云 MAX / AX3000 E2631 / AX3000 Pro+ SR6110 / AX5400 Pro+ SR6211 / 巡天青春版 AX1500 SR6001_T / 巡天 AX3000T E2631_T，严格零刷机可逆）。
- 仅适用于用户合法拥有的自有零售设备；全部配置与维护均由用户在局域网本机提供原厂管理员密码完成，**不做免密未授权利用**。
- 不分发任何原厂固件镜像、闭源二进制或第三方转发核心，不挂载任何返利链接。
- 静态官网 `zteplus.org` 仅作文档与下载引导，更新清单与 Ed25519 验签锚定 GitHub Releases。
- 本项目按 GPL-3.0「**按现状（AS IS）**」免费开源提供；操作前请妥善留存原厂 `config.bin` 冷备及宽带与 Wi-Fi 信息，日常使用与新机型实测均由机主自主决定并自行承担风险，作者与贡献者不对设备异常、数据或网络损失承担责任。
