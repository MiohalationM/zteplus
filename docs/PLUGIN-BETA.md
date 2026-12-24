# ZTEPlus 2.0 插件 Beta 使用与验收

**`v2.0.0` 为正式版，插件功能同发标注 Beta。** 7 款官方实用插件维护在各自独立开源仓库（索引见 [`plugins/`](../plugins/README.md)），可在面板「插件 → 探索市场」一键安装更新。插件支持热加载，安装、配置、启停与卸载无需重启路由器或面板。

完整版与 Lite 单槽宿主均已通过离线回归。BE5100 已真机验收 `lan-speed`、`ddns`、`wireguard`、`tailscale` 精简版（slim）、`home-dns` 与 `net-capture`。`tailscale` 完整版（full）与 `smart-qos` 待补验，`ZTEPlus-Lite` 单槽待在 E2631 上[真机验收](versions/v2.0.0-validation.md)。

---

## 1. 快速上手

1. **获取或打包 `.rpkg`**：
   - 官方 7 款插件可直接从面板 **「插件 → 探索市场」** 一键拉取，或按[插件目录](../plugins/README.md)前往各独立仓库下载/构建。
   - 使用 `cd src/zteplus && go run ./cmd/rpkg pack ...` 打包；本地自制包无需签名即可直接安装（面板展示签名状态与提示），公开发布建议附带 `.pub` 公钥。
2. **安装或从社区市场拉取插件**：
   - 打开 Web 控制台「插件」页，点击右上角 **「导入 .rpkg」** 拖入本地 `.rpkg` 包（同 ID 再次导入即为平滑升级），或进入 **「社区插件市场」** 按近期热度 / 星标 / 最近更新 / 综合排序与 7 大固定分类检索 GitHub `topic:zteplus-plugin` 仓库（亦支持直接粘贴任意 GitHub 仓库链接打开其 Latest Release），全部公开社区仓库均走 **SHA-256 验签镜像加速**，内置弱网空闲停滞检测、自动断点续传与一键安全取消安装；
   - 若某仓库 Release 同时提供完整版与精简版（如 `<id>-arm64.rpkg` 与 `<id>-arm64-slim.rpkg`）或多架构包，市场弹窗与自动更新会结合路由器本机架构和 `/Plugin` 剩余空间自动匹配最优版本。
3. **配置、自启与查看日志**：
   - 采用类 Docker `unless-stopped` 语义：启动插件自动开启开机自启，手动停止自动取消自启；首次安装网络插件且无冲突时自动接入全屋局域网，声明 `mcp.expose_status: true` 的插件首次安装默认开启只读 MCP（仍受全局 AI 开关控制，升级保留用户设定）；可在 **「配置」** 弹窗调整自定义图标、`ui-schema.json` 表单、原始 `config_files`、DNS / 原生 `REDIRECT` 范围与只读 MCP 开关（点击 **「保存并启动」** 保留显式关闭的自启开关）；
   - 开启 DNS 或转发钩子后，总览与广告拦截页顶部作用域栏及设备页会显示对应的插件接管徽章（自动豁免直连/UU/已暂停设备）；
   - 点击 **「启动 / 停止」** 控制运行状态，点击 **「日志」** 实时查看最近 64 KiB（Lite 为 16 KiB）标准输出/错误输出（支持 **「自动跟随 (2s)」**，切至后台自动暂停轮询），点击 **「打开界面」** 访问静态页面或反代后的插件 Web 后台（仅在 `network.lan_ports` 声明对应端口时显示局域网直连新窗口）；
   - 若插件声明了自定义 `actions`，可直接点击卡片上的动作按钮执行并查看命令输出；启用只读 MCP 的插件支持 `plugin_status_<id>(include_logs)` 与 `diagnose-plugin` 诊断提示。

---

## 2. 原生网络接入与故障兜底

- **可同时开启、重启自动恢复**：声明了 `network.dns_port` 与 `network.redirect_tcp_port` / `redirect_udp_port` 的插件可同时启用 DNS 上游转发和原生内核 `REDIRECT` 转发，且勾选「开机自启」后冷重启自动恢复，不再需要每次手动重连。
- **不断网底线**：
  - 插件 DNS 异常或超时时，`dnsguard` 毫秒级回落到 ZTEPlus 内置 DNS；
  - 插件停止、崩溃熔断（连续崩溃自动退避并停启）或卸载时，宿主立即撤销 `ZTEPLUS_PLUG_<ID>` 防火墙链与 DNS 转发钩子；
  - 缺少 `ip6table_nat` 内核模块的旧固件会自动跳过 IPv6 NAT，不影响 IPv4 正常转发。

---

## 3. 两种宿主的运行条件

| 项目 | 完整版（`/Plugin` ARM64） | Lite（`/status` ARMv5 单槽） |
|---|---|---|
| 插件数量 | 多插件并行 | 单槽（1 个常驻服务） |
| 包体 / 展开上限 | `32 MiB` / `64 MiB` | `4 MiB` / `8 MiB` |
| 闪存保护底线 | 默认安装后 `/Plugin` 至少剩余 `2.5 MiB`（`2,621,440 B`） | 全局严守 `/status ≥ 2.50 MiB` |
| 内存控制 | 优先真 `cgroup v1` 硬限，自动退回 RSS 巡检 | RSS 软看门狗（上限 32 MiB） |
| 运行日志 | 内存 64 KiB 环缓冲（零闪存磨损） | 内存 16 KiB 环缓冲 |
| 界面 / 网络 / MCP | 静态页 / HTTP 反代、原生 DNS + `REDIRECT` + `privileged`、可选只读 MCP | 表单配置与启停日志（不含 MCP 与 `REDIRECT`） |

---

## 4. 升级、回退与紧急救援

- **原地升级**。完整版在闪存不足以同时存放新旧包时，先把旧包和配置备份到 `tmpfs`，再原地替换。升级失败时尝试从内存备份恢复，成功后不保留旧版回退槽（`rollback_available: false`）。
- **双槽升级**。新版切换成功后，若旧包目录大小 ≥ `1 MiB`，或扣除安全底线后的可用空间不足 `4 MiB`，宿主会自动回收旧版回退槽（`rollback_available: false`）。仅当 `rollback_available: true` 时，才可在面板或工具箱手动回退。
- **工具箱 SSH 救援**：若某个插件引起网络异常或面板访问变慢，可在 `ZTEPlus-Tool` 救援页或 `zteplus ctl plugins` 逐项停用、回退（需有回退槽）、卸载或执行「全局禁启插件」；即使主程序彻底失联，也可点击「恢复原厂直连」由 `zteplus-watchdog-cleanup.sh` 清空全部 `ZTEPLUS_*`（含 `ZTEPLUS_PLUG_*`）接管链并恢复宽带直连。

---

## 5. 管理接口概览

- 完整版（`/api/v1`）：`GET /rpkg`、`GET /rpkg/placements`、`POST /rpkg/inspect`、`POST /rpkg/install`、`POST /rpkg/script`、`GET /rpkg/{id}/config`、`PUT /rpkg/{id}/config`、`GET/PUT/DELETE /rpkg/{id}/icon`、`POST /rpkg/{id}/{start|stop|restart|rollback|remove}`、`GET /rpkg/{id}/logs`、`POST /rpkg/{id}/action/{action}`、`ANY /rpkg-ui/{id}/{rest...}`，以及社区市场 `POST /rpkg/market`、`GET /rpkg/market/progress` 与 `POST /rpkg/market/cancel`。
- Lite 单槽（`/api/slot`）：`GET /api/slot`、`POST /api/slot/install`、`POST /api/slot/{config|start|stop|rollback|remove}`、`GET /api/slot/logs`。
