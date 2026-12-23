# ZTEPlus 工具箱（`ZTEPlus-Tool`）— 统一四端跨平台架构设计

> 目标：一套纯 Go 共享核心（`companion/core`）+ 一套共享本地交互界面（`companion/core/localui`），同时服务 **Windows / macOS / Linux / Android** 四个平台（**明确不支持 iOS**），覆盖中兴原厂固件路由器（`4B8+` / `7B4+` / `2B4+` / `7B6+` 等四大固件族，已真机验证 6 款设备）的**一键体检、配置冷备、Telnet 开关、SSH 固化、静默升级锁定、ZTEPlus / ZTEPlus-Lite 可选安装与升级、面板密码重置、两档恢复，以及桌面端 AI 调试命令行（`ctl`）与 MCP Stdio 桥接（`mcp`）**，且**不破坏 `src/zteplus` 路由器本体零第三方 Go 依赖红线**。

---

## 1. 选型结论

### 1.1 单一 Go 核心 + 单一内嵌 UI + 薄平台壳

| 维度 | 架构方案（Go Core + `core/localui` + 薄壳） | 对比：Electron / Tauri / 原生四套 UI / Python |
| --- | --- | --- |
| **四端复用（无 iOS）** | **Windows / macOS / Linux** 通过 `CGO_ENABLED=0` 一次交叉编译出单文件原生程序；**Android** 通过 `gomobile bind -target=android/arm64` 编译为 `zteplus.aar` 嵌入薄 Kotlin 壳；四端共享 100% 相同的 Go 工作流与响应式 Web UI。**明确不做 iOS**（iOS 侧载与 App Store 限制与局域网原厂引导/离线文件刷写定位不符） | 原生四套 UI 维护成本 4 倍且易漂移；Electron 体积 > 100 MiB；Python 依赖运行环境且难以移动端化 |
| **零外部进程依赖** | 纯 Go 实现 HTTP、AES-256-CBC、zlib、CRC32、Ed25519、RFC 854 Telnet 与纯 Go SSH（`golang.org/x/crypto/ssh`），核心链条**不含任何 `os/exec`**，100% 满足 Android 沙箱约束与 Windows 绿色单文件要求 | 依赖系统 `ssh.exe` / `python` 的脚本在 Android 上直接不可用，在桌面端也容易受环境变量/执行策略影响 |
| **仓库隔离** | `companion/` 使用独立 `companion/go.mod`，仅依赖 Go 官方子仓库 `golang.org/x/crypto`（Android 构建时的 `golang.org/x/mobile/bind` 仅在 `build-android.sh` 中临时解析并自动还原）；**`src/zteplus/go.mod` 始终保持 100% 零第三方依赖** | — |
| **协议一致性** | 与 `src/zteplus` 共享同一语言、脚本资产（内嵌脚本与 `src/zteplus/scripts/` 测试锁死字节一致）与升级清单格式 | — |

### 1.2 桌面端形态（Windows / macOS / Linux）：薄入口 + `--app=` 独立应用窗口 + 同体 `--cli`

- **默认图形模式（双击即用）**：
  - 调用 `localui.Start(...)` 在 `127.0.0.1:<随机端口>` 启动一次性令牌保护的本地 HTTP + SSE 服务；
  - `launcher.go` 优先以**无地址栏独立应用窗口（`--app=<url>`）**拉起系统已安装的 Chromium 系浏览器，视觉接近原生桌面应用，无需打包 WebView2/Chromium 运行时：
    - **Windows**：`msedge.exe --app=<url>` → `chrome.exe --app=<url>` → 回退 `rundll32 url.dll,FileProtocolHandler <url>`；
    - **macOS**：`Google Chrome --app=<url>` → `Microsoft Edge --app=<url>` → 回退 `open <url>`；
    - **Linux**：`google-chrome` / `chromium` / `chromium-browser` / `microsoft-edge`（`--app=<url>`）→ 回退 `xdg-open <url>`；
  - 支持 `--browser` 强制以常规浏览器标签页打开，支持 `--no-open`、`--listen` / `--addr`、`--work-dir` 与 `--version`。
- **macOS 分发封装（启动脚本 `.command` + 裸二进制 `.zip`）**：
  - 由 `companion/scripts/package-macos-app.sh` 在 Linux CI 上直接将交叉编译的 `darwin/arm64` 与 `darwin/amd64` 二进制打包为单顶层目录 `ZTEPlus-Tool-macOS/`（内含可双击的 `启动 ZTEPlus 工具箱.command`、`使用说明.txt` 与 `0755` 权限的 `zteplus-tool` 裸二进制）；
  - 采用 `.command` 启动脚本替代未公证 `.app` Bundle，避免 macOS 15–27 Gatekeeper 弹出“已损坏，移到废纸篓”，启动脚本会自动清除同目录二进制的 `com.apple.quarantine` 属性，且关闭终端窗口即可干净退出服务。
- **Linux 极简环境兼容**：
  - 即使无 `zenity` 等原生文件选择对话框，前端会根据 `/api/capabilities` 自动退化为浏览器 `<input type="file">` → `POST /api/upload` 与「下载备份」→ `GET /api/backups/download`。
- **无头命令行模式（`--cli`）与 AI / MCP 子命令（`ctl` / `mcp`）**：
  - 同一二进制通过 `--cli` 直接调用 `core/workflow`（`inspect` / `backup` / `telnet` / `ssh` / `lock-upgrade` / `install` / `restore` / `reset-panel-password` / `keygen` / `profiles`），附 `--json` 结构化输出，零重复代码；
  - 同一二进制还内置 `zteplus-tool ctl`（AI/MCP 诊断控制命令行）与 `zteplus-tool mcp`（Stdio JSON-RPC 2.0 桥接），通过 `core/mcpclient` 直连路由器 `/api/v1/mcp`，无需安装 Node.js 或 Python。

### 1.3 Android 形态（`companion/android`）：薄 Kotlin 壳 + `gomobile` AAR + WebView

Android 不重复实现任何路由协议或界面表单，而是通过 `companion/core/mobile.StartLocalUI(...)` 在应用进程内拉起与桌面完全一致的 `core/localui` 服务，由薄 Kotlin 壳（`applicationId = io.zteplus.companion`，`minSdk = 26`，`compileSdk/targetSdk = 35`，Gradle `8.11.1`，AGP `8.7.3`，Kotlin `2.0.21`）负责移动端系统能力桥接：

1. **强制 Wi-Fi 进程路由（`WifiNetworkBinder.kt`）**：
   - 使用 `ConnectivityManager.NetworkCallback` 构造 `NetworkRequest`：`addTransportType(TRANSPORT_WIFI)` 并显式 **`removeCapability(NET_CAPABILITY_INTERNET)`**；
   - 通过 `bindProcessToNetwork(network)` 将整个进程（含 Go runtime socket）绑定到当前 Wi-Fi，确保手机开启 5G 蜂窝数据、且刚重置的原厂路由器**没有外网**时，依然能稳定访问 `192.168.5.1`；退出时安全调用 `bindProcessToNetwork(null)` 解绑。
2. **前台保活服务（`CompanionService.kt`）**：
   - 声明 `foregroundServiceType="dataSync"`，在后台线程调用 `Mobile.startLocalUI(workDir, profileDir, BuildConfig.VERSION_NAME, activityListener)`；
   - 通过 `core/localui` 的 `HostHooks.OnActivityChange(busy, summary)` → `mobile.ActivityListener.onActivity(busy, summary)` 实时更新常驻通知栏进度，防止刷写或 SSH 固化过程中被 Android 后台省电策略回收；
   - 数据目录隔离：与**桌面端**（备份与 SSH 私钥存放于系统独立用户数据目录，升级或卸载程序不丢失）不同，Android 端 `workDir` 位于应用内部沙箱持久化存储（卸载 App 时系统会一并清除应用沙箱，因此请务必通过应用内「导出」经系统 **SAF** `CreateDocument` 将原厂冷备 `config.bin` 另存至下载目录或云盘）；加密档案 `profileDir` 位于 `noBackupFilesDir/ZTEPlus-Tool`，避免本机密钥随 Android Auto Backup 上传云端。
3. **响应式 WebView + SAF 文件与备份导出（`MainActivity.kt`）**：
   - 全屏 WebView 适配安全区（`env(safe-area-inset-*)` + `WindowInsets`），`configChanges` 覆盖横竖屏与深浅色切换，旋转屏幕不重建 WebView、不中断 SSE 进度流；
   - `shouldOverrideUrlLoading` 锁定应用内仅加载 `http://127.0.0.1:<port>/...`，外部 `https://` 链接交由系统浏览器打开；
   - `WebChromeClient.onShowFileChooser` 接入 `ActivityResultContracts.OpenDocument`（SAF），允许从手机存储/网盘直接挑选离线 `zteplus.xz`、`config.bin` 等文件并上传至 `POST /api/upload`；
   - `DownloadListener` 接入 `ActivityResultContracts.CreateDocument`（SAF），带会话令牌拉取 `GET /api/backups/download` 流式写入用户选定位置，方便持久化导出原厂冷备；
   - `network_security_config.xml` 允许 `127.0.0.1` 回环与局域网路由器明文 HTTP 通信。

---

## 2. 分层目录结构与接口契约

```text
companion/
├── go.mod                        # 独立模块 module zteplus-companion（仅依赖 golang.org/x/crypto）
├── README.md                     # 四端使用、本地构建与 CI/Release 指南
├── core/
│   ├── ztecfg/                   # 中兴 Type-4 config.bin 编解码、多机型密钥表、TelnetCfg + PortControl 补丁与往返校验
│   ├── webclient/                # 原厂 Web HTTP 客户端（SHA-256 加盐登录、会话抢占握手、设备信息、导出/导入 config.bin、重启等待）
│   ├── webadapter/               # webclient → workflow.WebAPI 适配器
│   ├── telnet/                   # 纯 Go RFC 854 Telnet 客户端（IAC 协商、登录、哨兵命令执行、base64 上传）
│   ├── sshclient/                # 纯 Go SSH 客户端（Ed25519 生成、双用户名探测、流式上传与 SHA-256 校验）
│   ├── shell/                    # 共享 ShellTransport 接口
│   ├── workflow/                 # 高层幂等状态机 + go:embed 资产（assets/：init.sh、watchdog、dropbear.gz、ca-certificates.crt）
│   ├── localui/                  # 四端共享回环 HTTP + SSE 服务、路由发现、应用内冷备库（backups.go）、加密档案库、上传/下载端点与 HostHooks
│   │   └── ui/                   # go:embed 零外链响应式中文向导（桌面 + 390px 移动竖屏，浅/深色自动适配）
│   ├── mcpclient/                # Streamable HTTP MCP 客户端、ai-profile.json (0600) 凭据管理与 Stdio JSON-RPC 2.0 桥接
│   └── mobile/                   # gomobile 兼容薄门面（StartLocalUI / LocalServer / ActivityListener + JSON Manager）
├── cmd/
│   └── zteplus-tool/             # 桌面三端（Windows / macOS / Linux）薄入口：HostHooks 原生选择器 + launcher.go + --cli + mcp_ctl.go（ctl/mcp）
├── android/                      # 薄 Kotlin / Gradle 8.11.1 工程（app/libs/zteplus.aar 由 build-android.sh 生成，不入库）
└── scripts/
    ├── package-macos-app.sh      # 跨平台生成 macOS 启动包 .zip（启动脚本 .command + 使用说明.txt + zteplus-tool）并验证权限与条目
    └── build-android.sh          # gomobile bind (-javapkg=io.zteplus.core) + Gradle APK + .sha256（自动还原 go.mod/go.sum）
```

### 2.1 `core/localui` 宿主钩子与新增通用端点

`companion/core/localui` 通过 `HostHooks` 解耦平台差异，使桌面端与 Android 共享同一份服务端与前端：

- **`HostHooks`**：
  - `PickFile` / `PickDir` / `OpenDir`：桌面端按系统注入原生对话框与资源管理器打开能力；Android 端留空（`nil`），由前端自动切换至通用上传/下载路径；
  - `OnActivityChange(busy bool, summary string)`：工作流开始、阶段更新与结束时触发，供 Android `CompanionService` 实时更新前台通知栏。
- **跨端文件与能力端点（均受同一回环会话令牌保护）**：
  - `GET /api/capabilities`：上报 `platform`、`native_picker`、`native_dir_picker`、`can_open_dir`、`upload_supported`、`download_supported`；
  - `GET / DELETE /api/backups`：应用内原厂冷备库列表（展示时间、固件、SHA-256、文件路径与下载链接）与安全清理；
  - `POST /api/upload`：接收 `multipart/form-data`（上限 10 MiB，严格文件名清洗与防路径穿越），以 `0600` 权限落盘至 `<workDir>/uploads/<时间戳-文件名>` 并返回绝对路径；
  - `GET /api/backups/download?path=...`：通过 `filepath.Rel` 严格限定在 `<workDir>/backups/` 子目录内（零目录穿越），以 `Content-Disposition: attachment` 导出备份文件（Android 侧由 `DownloadListener` 桥接至 SAF `CreateDocument` 另存）。

### 2.2 `core/mobile` gomobile 桥接契约

为满足 `gomobile bind` 的导出类型约束（仅允许基础标量、`string`、`[]byte`、`error`、导出结构体与简单回调接口，禁止导出 `context.Context`、`func`、`map` 或结构体切片），`companion/core/mobile` 暴露：

- `StartLocalUI(workDir, profileDir, version string, listener ActivityListener) (*LocalServer, error)`
- `(*LocalServer).URL() / BaseURL() / Token() / WorkDir() / Stop() error`（`Stop` 内置有界超时优雅关闭）
- 保留原有 `Manager` + `ProgressListener` JSON-in / JSON-out 编程接口，供无 UI 脚本或未来原生组件调用。

### 2.3 `core/mcpclient` 与路由器原生 MCP 协同

- **协议对接**：直连路由器局域网 Streamable HTTP MCP 服务端 `/api/v1/mcp`（Bearer 令牌鉴权，覆盖 **30 个路由器工具** = 18 只读含原厂 Wi-Fi/FFE/CSP 遥测 + 6 标准写 + 6 默认锁定的 Level-3 原厂底层调优工具、3 个资源与运维提示词，完整遵循路由器 Web UI「管理 → AI 与 MCP」的分工具/分组开关）。
- **凭据解析优先级**：CLI 参数（`--url` / `--token`）> 环境变量（`ZTEPLUS_URL` / `ZTEPLUS_AI_TOKEN`）> `<ProfileDir>/ai-profile.json`（原子写入且权限严格锁定 `0600`）> 默认端点 `http://192.168.5.1:9099/api/v1/mcp`。
- **双模式复用**：
  - `zteplus-tool mcp` 仅转接到路由器。旧客户端提交本机操作时提示机主手动处理，包含旧操作的批量请求整体拒绝。
  - `zteplus-tool ctl`：暴露 `login`、`logout`、`tools`、`status`、`doctor`、`dns-logs`、`adblock-lookup`、`connections`、`capture`、`probe`、`logs`、`iptables`、`export`、`call` 等结构化 JSON 子命令，配合仓库 [`skills/zteplus-router/SKILL.md`](../../skills/zteplus-router/SKILL.md) 供终端运维与 AI Agent 直接调用。
- **内嵌部署资产说明**：`companion/core/workflow/assets/` 内嵌 `init.sh`、`zteplus-watchdog-cleanup.sh`、3 套分平台 Dropbear `2026.94` 运行时（`dropbear.gz` ARM32、`dropbear-arm64.xz` 静态 AArch64 musl、`dropbear-arm5.xz` 静态 ARMv5 软浮点 musl，均为 MIT-style / MIT，仅用于离线一键 SSH 引导，绝不打包入路由器控制面）与 `ca-certificates.crt`（Mozilla CA 根证书包，MPL-2.0），用于在无外网环境下一次完成离线 SSH 固化与初始化部署；完整合规披露见 [`THIRD_PARTY_NOTICES.md`](../../THIRD_PARTY_NOTICES.md) 与 [`SOURCE-OFFER.md`](../../SOURCE-OFFER.md)。

---

## 3. 构建、CI 与多平台发布流水线

### `v2.0.0` 工具箱与插件的交付边界

下表为[首发计划](../ROADMAP.md)中的目标。工具箱沿用现有平台、数据目录、应用 ID、MCP 服务名与 `companion_*` 工具 ID。

| 用户选择 | 工具箱行为 | 验收重点 |
|---|---|---|
| 仅开通 SSH | 先冷备并验证往返，验证公钥 SSH 后关闭临时 Telnet。到此即可结束 | 不要求安装面板、插件或 AI 客户端 |
| 安装或升级面板 | 从正常更新清单选择匹配的完整版或 Lite 宿主。插件 Beta 入口单独展示 | 不自动下载或授权示例。按设备与固件续接，断线后先核实提交结果 |
| 试用插件 Beta | 提供 [RPKG v1](RPKG-V1.md) 的离线预检和资源预览。管理员选择本地包，由宿主重新验证身份、能力和权限 | 不依赖在线目录，不导入旧格式。宿主更新与插件信任记录分开 |
| 面板失联 | 从独立维护通道停用扩展，按归属清理并复检原厂网络、DNS 和面板 | 插件登记损坏仍可救援，两档恢复仍可用 |

完整版路由器 MCP 按需接入，工具箱手动维护可独立使用。Lite 不承载路由器 MCP。详见[手机重连、原厂升级与 AI 运维](CONSOLE-AND-TIMELINE.md)。

### 现有构建与验证范围

> **平台验证范围**。各路由器的历史记录见[六机型档案](../devices/README.md)。Windows (`amd64`) 与 macOS (Apple Silicon `arm64`) 端 `ZTEPlus-Tool` 已有实机记录。macOS (`amd64`)、Linux、Android 已有 CI 自动构建与核心单测。Android 纯 Wi-Fi 全流程的真机结果在发布后单列。

| 流水线 | 覆盖范围 | 关键保障 |
| --- | --- | --- |
| **CI (`.github/workflows/ci.yml`)** | `web`、`go`（路由器本体）、`companion`（`gofmt` / `go vet` / `-race` / 脚本 `bash -n` + `shellcheck`）、`companion-desktop`（5 平台交叉编译矩阵 + macOS `.zip` 启动包打包验证）、`companion-android`（JDK 17 + Gradle 8.11.1 + `gomobile bind` + `assembleDebug` + `git diff` 确认 `go.mod`/`go.sum` 零污染）、`tools`；支持 `workflow_call` 传入 `ref` 供发版流水线直接复用 | 每次 PR/push 与每次正式发版均先拦截四端编译回归、脚本语法问题与 Android/gomobile 绑定破坏 |
| **Release (`.github/workflows/release.yml`)** | `prepare`（锁定 tag 对应精确提交 SHA 并前置校验正式签发 Secrets）→ 并行 `ci`（复用 `ci.yml`）+ `build-android` → `build-release` → `publish-release`，正式 tag 发布交付：1) 路由器 ARM64 `zteplus.xz`（CRC32 + 强制内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标）与 `zteplus-lite-arm5.xz`；2) 签名 `manifest.json`（覆盖 `ZTEPLUS-MANIFEST-V1`/`V2` 规范载荷）+ `manifest.json.sig`；3) 完整许可证合规包 `ZTEPlus-LICENSES-<tag>.tar.gz`；4) 桌面 5 目标（`windows-amd64.exe`、`darwin-arm64.zip`、`darwin-amd64.zip`、`linux-amd64`、`linux-arm64`）；5) 正式签名 Android `android-arm64.apk`；6) 统一校验汇总 `SHA256SUMS.txt` | 全流程运行在 `ubuntu-latest` runner，全部下游任务强制检出并核对同一精确提交 SHA；正式 tag 推送强制要求 `RELEASE_ED25519_PRIVATE_KEY` 与 Android 正式签名 Secrets（传递 `REQUIRE_RELEASE_SIGNING=1` 且禁止静默回退 Debug APK）；仅手动 `workflow_dispatch` 未配置 Android Keystore 时以 `ZTEPlus-Tool-android-debug-preview.apk` 明确标注预览包；临时 Keystore 在 `if: always()` 中强制清理 |

---

## 4. 核心安全与可逆红线

1. **先备份再写入**：任何修改（包括开 Telnet、固化 SSH、安装 ZTEPlus）前，强制先下载并验证原厂 `config.bin` 存入本地 `backups/<时间戳>/` 及 `manifest.sha256`。
2. **往返校验防变砖**：每次重编码 Type-4 `config.bin` 后，必须重新解码并与修改后的 XML 逐字节一致，才允许上传到路由器；编码器按原厂 C 版 `cspd` 实证规范固定追加 `16 - (plain_size % 16)`（`1..16`）字节零填充（含 `plain_size % 16 == 0` 时的完整 16 字节零块，同时解码端向后兼容历史 0 字节填充文件）。
3. **不碰原厂核心插件行**：绝不修改/删除原厂 `uu` / `wanchen` 的 `PluginInfo` 行；操作 `ssh32` / `zteplus` 前强制核对 `StartCMD`。
4. **闪存底线保护**：写入 `/Plugin` 前必须检查剩余空间扣除新包后仍 `>= 2.5 MiB`（2,621,440 B）。
5. **先验 SSH 后关 Telnet**：`SetupSSH` 必须确认新生成的 Ed25519 私钥可正常 SSH 登录成功后，才默认关闭明文 Telnet（且锁定 4 项静默升级开关）。
6. **本地界面最小攻击面**：本地 UI 服务仅绑定 `127.0.0.1` 随机端口，强制一次性 Token 鉴权（`X-ZTEPlus-Token` 头或 `HttpOnly; SameSite=Strict` Cookie）、校验 `Host` 与 `Origin`、禁止跨域与严格 CSP；上传限额 10 MiB 并清洗文件名，备份下载严格限制在 `<workDir>/backups/` 内；日志与事件流经 `workflow.Redact` 过滤，严禁输出管理员密码、Telnet 口令、SSH 私钥或 Wi-Fi PSK。
7. **多机型扩展点**：`ztecfg` 将型号密钥表、内部主板代号别名（`Aliases`，如 `E3710P` → `SR7110`）与配置策略抽象为 `DeviceProfile`，配合分档最长词元匹配（防止短前缀 `BE5100` 遮蔽 `BE5100 Pro+`）及同密钥兄弟机型 `DevInfo` 隔离（`workflow.ResolveContainerProfile`）；未来扩展中兴其他 4B8+ 机型只需追加 Profile，本地 UI 下拉框按 `/api/profiles` 动态渲染，无需改工作流或四端壳。
