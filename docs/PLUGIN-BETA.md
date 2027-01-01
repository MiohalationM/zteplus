# ZTEPlus 插件 Beta 使用与验收

**插件生态标注 Beta（支持 RPKG v1.1 / v1.2 公共组件、社区通用运行时与 USB 外置存储 Beta）。** 9 款官方实用插件与官方统一公共底座（`zteplus-box`）维护在各自独立开源仓库（索引见 [`plugins/`](../plugins/README.md)），可在面板「插件 → 探索市场」一键安装更新。插件支持热加载，安装、配置、启停与卸载无需重启路由器或面板。

完整版与 Lite 单槽宿主均已通过离线回归。BE5100 已真机验收 `zteplus-box`、`lan-speed`、`ddns`、`wireguard`、`tailscale` 精简版（slim）、`home-dns`、`net-capture` 与 `ssh-tunnel`。`tailscale` 完整版（full）、`smart-qos` 与 `mcast-relay` 已完成离线 / CI 验收、待真机补验，`ZTEPlus-Lite` 单槽待在 E2631 上[真机验收](versions/v2.0.0-validation.md)。

---

## 1. 快速上手

1. **获取或打包 `.rpkg`**：
   - 官方 9 款插件与官方统一公共底座（`zteplus-box`）可直接从面板 **「插件 → 探索市场」** 一键拉取，或按[插件目录](../plugins/README.md)前往各独立仓库下载/构建。
   - 使用 `cd src/zteplus && go run ./cmd/rpkg pack ...` 打包；本地自制包无需签名即可直接安装（面板展示签名状态与提示），公开发布建议附带 `.pub` 公钥。
2. **安装或从社区市场拉取插件**：
   - 打开 Web 控制台「插件」页，点击右上角 **「导入 .rpkg」** 拖入本地 `.rpkg` 包（同 ID 再次导入即为平滑升级），或进入 **「社区插件市场」** 按近期热度 / 星标 / 最近更新 / 综合排序与 7 大固定分类检索 GitHub `topic:zteplus-plugin` 仓库（亦支持直接粘贴任意 GitHub 仓库链接打开其 Latest Release），全部公开社区仓库均走 **SHA-256 验签镜像加速**，内置弱网空闲停滞检测、自动断点续传与一键安全取消安装；
   - 若某仓库 Release 同时提供完整版、精简版或公共组件轻量版（如 `<id>-arm64.rpkg`、`<id>-arm64-slim.rpkg`、`<id>-arm64-shared.rpkg`）或多架构包，市场弹窗与自动更新会结合路由器本机架构、已装公共组件（`zteplus-box` / 内建 `builtin_applets`）和目标存储（`/Plugin` 或已绑定 USB 卷）剩余空间自动匹配最优版本。
   - **RPKG v1.1 核心增强（`v2.1+`）**：新增 `kind: "runtime"` 公共组件包与 1 层 `requires_pkg` 依赖（含 `optional: true` 软复用）、`entry_mode: "xz_runtime"` 闪存压缩态按需解压至 `tmpfs` 内容寻址 `.exec-cache`、0 常驻内存定时 `schedule` 任务（`@every` / 5 字段 cron）、`reload` 零中断热重载、`healthcheck` 探活自愈、`auto_port` / `unix_socket` 动态管理入口（消除端口冲突），以及按 `manifest.host_api` 权限令牌强校验的宿主能力桥（`notify`、`devices:read`、`network:read`、`events:sub`［含 `pcdn_alert` / `device_new` / `health_alert` / `day_rolled`］、`summary:write`、`plugins:read`、`traffic:read`、`dns:read`［仅脱敏聚合，绝不暴露浏览历史］、`system:read`）。
   - USB 已绑定、可写且剩余空间高于 `64 MiB` 时，宿主为 USB 插件、`task` 和声明 `requires.storage: "usb_preferred"` 的闪存服务自动注入 `$RPKG_USB_DATA_DIR`。安全弹出会停止获配该目录的运行中插件，不影响无 USB 依赖的普通闪存服务。
3. **配置、自启与查看日志**：
   - 采用类 Docker `unless-stopped` 语义：启动插件自动开启开机自启，手动停止自动取消自启；首次安装网络插件且无冲突时自动接入全屋局域网，声明 `mcp.expose_status: true` 的插件首次安装默认开启只读 MCP（仍受全局 AI 开关控制，升级保留用户设定）；可在 **「配置」** 弹窗调整自定义图标、`ui-schema.json` 表单、原始 `config_files`、DNS / 原生 `REDIRECT` 范围与只读 MCP 开关（点击 **「保存并启动」** 保留显式关闭的自启开关）；
   - 开启 DNS 或转发钩子后，总览与广告拦截页顶部作用域栏及设备页会显示对应的插件接管徽章（自动豁免直连/UU/已暂停设备）；
   - 点击 **「启动 / 停止」** 控制运行状态，点击 **「日志」** 实时查看最近 64 KiB（Lite 为 16 KiB）标准输出/错误输出（支持 **「自动跟随 (2s)」**，切至后台自动暂停轮询），点击 **「打开界面」** 访问静态页面或反代后的插件 Web 后台（仅在 `network.lan_ports` 声明对应端口时显示局域网直连新窗口）；
   - 若插件声明了自定义 `actions`，可直接点击卡片上的动作按钮执行并查看命令输出；启用只读 MCP 的插件支持 `plugin_status_<id>(include_logs)` 与 `diagnose-plugin` 诊断提示。

---

### USB 迁移与日志归档

1. 完整版打开 **插件中心 → USB 存储**，选择原厂已经挂载的可写分区并绑定。弹窗每 2 秒刷新，同一设备的重复挂载只显示一次。
2. 先在已安装列表停止插件，再选 **移至 USB** 或 **迁回机内**。当前包、回退版本和可写数据一起迁移，配置留在机内。核验、登记成功后才清理原件。迁移时保持供电和连接，完成后按需重新启动。声明必须使用 USB 的插件不能迁回，在线脚本请先迁回再编辑。
3. **归档系统操作事件** 和 **归档插件输出** 分别开启，默认都关闭。文件位于 `.zteplus/logs/log-*.json`。同一段内，同一插件相同的脱敏消息合并并记录次数，系统事件保留各自序号。日志轮转保留最近 8 段，每段至多 1 MiB。输出可能含隐私信息，请勿通过共享目录公开。
4. 拔盘前先点 **安全弹出**，再从原厂管理页弹出。意外拔盘后，重新接入原盘可补写内存中还保留的日志。超出缓冲容量、断电或重启可能丢失未写入的记录。

相同来源、签名状态和内容的 USB 插件重复安装时，会先核验现有文件。核验成功后直接复用，保留旧版回退槽和正在运行的服务。可写数据库各自独立。

## 2. 原生网络接入与故障兜底

- **可同时开启、重启自动恢复**：声明了 `network.dns_port` 与 `network.redirect_tcp_port` / `redirect_udp_port` 的插件可同时启用 DNS 上游转发和原生内核 `REDIRECT` 转发，且勾选「开机自启」后冷重启自动恢复，不再需要每次手动重连。
- **不断网底线**：
  - 插件 DNS 异常或超时时，`dnsguard` 毫秒级回落到 ZTEPlus 内置 DNS；
  - 插件停止、崩溃熔断（连续崩溃自动退避并停启）或卸载时，宿主立即撤销 `ZTEPLUS_PLUG_<ID>` 防火墙链与 DNS 转发钩子；
  - 缺少 `ip6table_nat` 内核模块的旧固件会自动跳过 IPv6 NAT，不影响 IPv4 正常转发。

---

## 3. 三种存储 / 宿主形态的运行条件

| 项目 | 完整版内置（`/Plugin` ARM64） | 完整版 USB 外置存储（`v2.1` Beta） | Lite（`/status` ARMv5 单槽） |
|---|---|---|---|
| 插件数量 | 多插件并行 | 多插件并行（按 `.zteplus/volume-id` 隔离绑定） | 单槽（1 个常驻服务） |
| 包体 / 展开上限 | `32 MiB` / `64 MiB` | `128 MiB` / `256 MiB` | `4 MiB` / `8 MiB` |
| 存储保护底线 | 默认安装后 `/Plugin` 至少剩余 `2.5 MiB`（`2,621,440 B`） | 绑定与安装后 USB 卷至少剩余 `64 MiB`（不触发 `umount`） | 全局严守 `/status ≥ 2.50 MiB` |
| 执行方式 | 原生或 `xz_runtime` 按需解压至 `tmpfs` | `ext4/ext3/f2fs/btrfs/xfs` 原生直跑；`FAT32/exFAT/NTFS` 经 `.exec-cache` 暂存 | 原生 / `.xz` 解压 |
| 内存控制 | 优先真 `cgroup v1` 硬限，自动退回 RSS 巡检 | 同完整版（插拔切至 `waiting_usb` / `usb_detached`，零崩溃误报） | RSS 软看门狗（上限 32 MiB） |
| 运行日志 | 内存 64 KiB 环缓冲（零闪存磨损） | 内存 64 KiB 环缓冲（零闪存磨损） | 内存 16 KiB 环缓冲 |
| 界面 / 网络 / MCP | 静态页 / 动态端口 / Unix Socket 反代、原生 DNS + `REDIRECT` + `privileged`、宿主能力桥与可选只读 MCP | 同完整版 | 表单配置与启停日志（不含 MCP 与 `REDIRECT`） |

---

## 4. 升级、回退与紧急救援

- **原地升级**。完整版在闪存不足以同时存放新旧包时，先把旧包和配置备份到 `tmpfs`，再原地替换。升级失败时尝试从内存备份恢复，成功后不保留旧版回退槽（`rollback_available: false`）。
- **双槽升级**。新版切换成功后，若旧包目录大小 ≥ `1 MiB`，或扣除安全底线后的可用空间不足 `4 MiB`，宿主会自动回收旧版回退槽（`rollback_available: false`）。仅当 `rollback_available: true` 时，才可在面板或工具箱手动回退。
- **便携备份插件配置配方（`v2.1+`）**：导出 `.zteplus` 便携备份与本机快照时，仅记录不含密钥的轻量插件配方（ID、版本、仓库来源、非敏表单项、网络范围与自启/MCP 开关），**绝不打包插件二进制、在线脚本、原始配置文件或 `secret: true` 字段**。恢复备份后**不会自动联网下载插件**，而是在插件中心展示「待恢复的插件配置配方」列表，由机主手动安装对应插件后一键应用配置（且始终保留目标路由本机已配置的密钥）。
- **工具箱 SSH 救援**：若某个插件引起网络异常或面板访问变慢，可在 `ZTEPlus-Tool` 救援页或 `zteplus ctl plugins` 逐项停用、回退（需有回退槽）、卸载或执行「全局禁启插件」；即使主程序彻底失联，也可点击「恢复原厂直连」由 `zteplus-watchdog-cleanup.sh` 清空全部 `ZTEPLUS_*`（含 `ZTEPLUS_PLUG_*`）接管链并恢复宽带直连。

---

## 5. 管理接口概览

- 完整版（`/api/v1`）：`GET /rpkg`、`GET /rpkg/placements`、`POST /rpkg/inspect`、`POST /rpkg/install`、`POST /rpkg/script`、`GET /rpkg/{id}/config`、`PUT /rpkg/{id}/config`、`GET/PUT/DELETE /rpkg/{id}/icon`、`POST /rpkg/{id}/{start|stop|restart|rollback|remove}`、`GET /rpkg/{id}/logs`、`POST /rpkg/{id}/action/{action}`、`ANY /rpkg-ui/{id}/{rest...}`；
  - USB 外置存储（Beta）支持 `GET /rpkg/usb`、`POST /rpkg/usb/{bind|eject|unbind}`、`PUT /rpkg/usb/logs` 和 `PUT /rpkg/{id}/storage`。
  - SDK 与环境上下文：`GET /rpkg-sdk/{theme.css|bridge.js|context}`；
  - 备份插件配方（`v2.1+`）：`GET /system/backup/plugin-recipes`、`POST /system/backup/plugin-recipes/{id}/apply`、`DELETE /system/backup/plugin-recipes`；
  - 社区市场：`POST /rpkg/market`、`GET /rpkg/market/progress` 与 `POST /rpkg/market/cancel`。
- Lite 单槽（`/api/slot`）：`GET /api/slot`、`POST /api/slot/install`、`POST /api/slot/{config|start|stop|rollback|remove}`、`GET /api/slot/logs`。
