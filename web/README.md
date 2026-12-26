# ZTEPlus Web 控制台

`web/` 是 ZTEPlus 路由器端内嵌的离线 **Preact + Vite** 单页管理控制台（构建产物同步输出至 [`src/zteplus/web/dist/`](../src/zteplus/web/dist/) 并通过 `//go:embed` 编译进单二进制），零外链脚本与字体（字体使用本地打包的 `@fontsource-variable/geist`），统一承载登录、首次引导向导与全功能管理控制台。

## 导航与核心模块（7 个顶层页面）

桌面端使用左侧分组导航（**家庭网络 / 网络增强 / 管理**）。视口宽度 `≤ 950 px`（含 `390px` 移动端）时切换为底部 4 个常用入口（`网络总览`、`联网设备`、`DNS/过滤`、`实用工具`）与「更多」（含 `流量监控`、`插件中心`、`系统与维护`）。

- **家庭网络**：
  - **网络总览（`/`）**：5 张主网格卡片覆盖实时流量速率（支持 `live` / `1h` / `24h`）、DNS 与域名过滤快捷开关、扩展插件（`.rpkg` Beta）状态与快捷入口、在线设备速览，以及路由器资源卡（CPU、内存、`/Plugin` 可用空间、连接数与健康中心直达入口）；另可通过 `/proxy` 旧书签兼容跳回总览。
  - **流量监控（`/traffic`）**：支持 `24h` / 全部日期刻度、均速与峰值统计、WAN 累计流量与设备流量排行。
  - **联网设备（`/devices`）**：按设备 `adblock_only` / `direct_clean` 角色、过滤白名单、UU 共存与定时暂停策略。
    - 已安装支持 `/api/limits` 的 [智能流控插件](https://github.com/MiohalationM/zteplus-plugin-smart-qos) 时，可点击速率或连接数在「限速与连接」按 MAC 设置上限；未安装时不展示多余按钮或安装引导。其他已运行插件亦可通过 `manifest.web_ui.device_action` 在设备详情弹窗声明式挂载扩展入口。
    - 下载限速需要上下行模式。只想控制并发可在插件中选择「仅限连接数」。TCP 软上限仅统计设备发起的 IPv4 TCP 连接，每 5 秒复查一次。列表的总连接数还包含 UDP 等记录。硬件加速流量可能绕过软件限速。双 WAN 环境按设备汇总计数，仅限制插件选定的出口。
    - 留空或填 0 解除对应上限。规则随 MAC 跟踪当前地址，离线或地址冲突时等待确认。随机 MAC 改变后需重新设置。「已设上限」筛选项只统计当前可读取的 MAC 规则。
- **网络增强**：
  - **DNS 与域名过滤（`/adblock`，别名 `/dns`）**：零指针域名过滤引擎（16 规则槽、17 个内置预设、3 套一键组合方案 `极简` / `均衡` / `强效`、全局统一自动刷新、黑白名单、多档暂停与实时查询日志），提供隐私、恶意/追踪与通用域名过滤；国内加密 DNS（DoT/DoH）选库/测速弹窗（最多 12 上游、缓存最高 `8192` 条、周期自动测速与自动优选、原厂回退）及最多 `256` 条即时保存的内网域名。
  - **实用工具（`/network`）**：提供 SideStore `10.7.0.1` 局域网无线续签、WOL 网络唤醒、IPv6 后缀墙、Home Assistant 令牌管理与桥接。
  - **插件中心（`/plugins`，Beta）**：热加载 `.rpkg` 扩展插件、在线脚本编辑、社区插件市场与内嵌/独立界面挂载（详见下节）。
- **管理**：
  - **系统与维护（`/system`，支持 `/ai`、`/mcp`、`/notifications` 直达别名）**，含三标签页：
    - **状态与维护**：系统状态、处理器调度（`cpu.online` / `cpu.host_allowed` / `cpu.max_procs`）、安全护盾与原厂静默升级状态、一键体检、**健康中心与自动化**（本机样本对比、最多 16 条事件自动化规则与近期执行历史）、单文件 Ed25519 签名（`ZTEPSIG1`）自更新（35 秒确认窗口与 `423 update_pending_readonly` 只读试用保护）、加密配置备份与脱敏诊断包。
    - **AI 与 MCP**：纯局域网 Streamable HTTP MCP（`/api/v1/mcp`）开关（首次启用默认只读）、Bearer 令牌管理、**30 项内置路由器工具**（18 只读 + 6 常规运维 + 6 默认锁定的 Level-3 原厂底层调优）、**按插件独立授权的只读诊断工具**（`plugin_status_<id>`）、3 项资源与 3 项内置 Prompt、调用审计，以及 5 标签页一键复制客户端配置（`通用 mcp.json`、`Claude Code`、`Codex`、`Antigravity`、`CLI / Stdio`）。
    - **消息通知**：多渠道推送配置、失败有限退避与发送测试。

## 插件中心（`.rpkg` Beta）与事件记录

1. **热加载与本地导入**：支持上传标准 `.rpkg`（`tar.gz` / `tar` / `tar.xz`，最大 `32 MiB`）即时热加载，**无需重启路由器或控制面板**。发布者公钥 `.pub` 为可选项，本地自制或未签名插件也可直接导入；上传前可预览包元数据、权限与内存配额，并可勾选安装后立即启动。
2. **社区插件市场**：内置基于 GitHub Topics（`topic:zteplus-plugin`）的搜索与直装入口，支持关键词检索或直接输入 `owner/repo` 读取最新 Release 的 `.rpkg` 与可选 `.pub` 资产。社区插件未经官方审核，请自行核对作者与来源。
3. **在线脚本编辑器**：无需本地打包，直接在控制台新建或编辑 `/bin/sh` 插件（`run.sh` / 可选 `stop.sh` / 可选配置文件挂载于 `RPKG_CONFIG_DIR`），自动生成 `manifest.json` 并受宿主进程组、内存限额与 `cpu_affinity`（`auto` / `non_cpu0` / `0` / `1`）托管。
4. **原生网络钩子**：对清单声明网络能力的插件，可在配置弹窗按全部设备或指定设备配置原生 DNS 与 `REDIRECT` 接管范围，并在卡片徽章实时展示 DNS 应答/回落计数及 IPv4/双栈 `REDIRECT` 链状态。
5. **界面挂载与实时日志**：
   - 插件声明的 Web 界面由宿主经 `/api/v1/rpkg-ui/<id>/` 反向代理，以同源 `SAMEORIGIN`（`frame-ancestors 'self'`）`iframe` 嵌入面板，同时支持 `/plugins?ui=<id>&view=standalone` 独立精简顶栏视图与可选新窗口直连；
   - 运行日志弹窗基于内存 `64 KiB` 环形缓冲（零闪存写入），默认每 **2 秒**自动跟随拉取最新输出。
6. **风险边界与事件记录**：原生插件与路由器共享内核，网络访问范围、监听端口与 IPC 无强隔离；请仅安装可信来源。顶栏「事件记录」支持切换「操作时间线」与「系统提醒」，并导出 `zteplus-timeline.json`。详见[页面与授权边界](../docs/design/PLUGIN-RISK-AND-UI.md)与[离线核对方法](../docs/design/CONSOLE-AND-TIMELINE.md)。

[Lite 单槽界面](../src/zteplus/cmd/zteplus-lite/ui.html)单独内嵌，仅支持声明式页面与轻量单程序包，无 AI MCP 或 `cgroups` 硬内存隔离。

## 运行状态与排障

- 「系统与维护」处理器调度信息来自 `GET /api/v1/status`（`cpu.online`、`cpu.host_allowed`、`cpu.max_procs`）；插件中心展示清单声明的 `cpu_affinity` 策略（`auto` / `non_cpu0` / 指定核）及宿主观测的 `cgroup_active` 与 `rss_bytes`。
- 「DNS 优选」区分上次定时检测、切换结果与下次检查；连续失败时列出错误类型、上次成功时间与冷却截止时间。
- 宿主可访问时先查事件记录、健康中心与网络体检；无法访问时从 `ZTEPlus-Tool` 检查救援 SSH 通道与插件停用入口。

## 主题切换

桌面端在侧栏左下角，移动端和登录页在顶部。太阳/月亮表示当前显示效果，跟随系统时桌面端显示「自动」、紧凑按钮显示 `A`。偏好保存在浏览器 `zteplus-theme` 中并跨同源标签页同步。

| 系统外观 | 从自动状态开始连续点击 | 下载 / 上传曲线（自动状态） |
| --- | --- | --- |
| 浅色 | 自动浅色 → 深色 → 浅色 → 自动浅色 | 蓝色 / 紫色 |
| 深色 | 自动深色 → 浅色 → 深色 → 自动深色 | 蓝色 / 青绿色 |

深浅主题共用布局并在切换时合并快速连点，避免跳色或整屏重载。

## 网速与动效

- **实时数据**：收到后立即以等宽数字刷新，连续采样按时间左移并用 `160 ms` 接上新线段。
- **切换时间范围**：保留已有曲线，以右端为锚点做 `260–385 ms` 非线性缩放；60 秒内复用同一范围成功响应。
- **查看采样点**：按时间戳锁定读数并暂停续接动画；系统启用「减少动态效果」时直接显示最终状态。

全部动画由浏览器端执行，不触发额外路由器请求；体积要求见[前端构建契约](../docs/design/API-CONTRACT.md#01-前端构建契约)。

## 开发、测试与 CI 体积预算

在 `src/zteplus/` 启动本机模拟后端（内置演示密码见 [`devmock_enabled.go`](../src/zteplus/devmock_enabled.go)，切勿部署至生产路由器）：

```bash
cd src/zteplus
go run -tags devmock . --dev-mock --listen 127.0.0.1:9099
```

另开终端在 `web/` 开发调试：

```bash
cd web
npm ci
npm run dev
```

提交前在 `web/` 运行全套离线测试与生产构建，并将源码与生成的 [`src/zteplus/web/dist/`](../src/zteplus/web/dist/) 一同提交：

```bash
cd web
npm test && npm run build
```

| 检查项 | 规则与说明 |
| --- | --- |
| 单元测试（`npm test`） | `node --test tests/*.test.mjs`（全部使用合成数据与本地响应，覆盖插件、时间线、AI MCP、自动化、资源状态、升级只读保护与图表等） |
| 产物同步检查 | [CI](../.github/workflows/ci.yml) 执行 `npm run build`（含 `tsc --noEmit`）后校验 `src/zteplus/web/dist/` 无未提交差异与未跟踪文件 |
| 静态资源体积预算 | [CI](../.github/workflows/ci.yml) 逐文件 `gzip (level 9)` 合计 **`≤ 250 KiB`**；单个 `.js` 文件**原始未压缩体积（raw bytes）`≤ 100 KiB`**；零外链脚本/字体 |
| 离线预览边界 | `--dev-mock` 使用临时目录与模拟进程，真实路由器上的 `cgroup`、硬件加速、冷启自启与带载表现须单独真机验收 |
