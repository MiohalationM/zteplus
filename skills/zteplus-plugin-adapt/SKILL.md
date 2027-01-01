---
name: zteplus-plugin-adapt
description: 将已有静态二进制、社区免编译 Lua 5.1 脚本或自定义常驻服务、页面、官方公共组件封装为 ZTEPlus RPKG v1/v1.1/v1.2 (.rpkg) 插件，涵盖官方统一公共底座（zteplus-box v2.6.0+）Lua 沙箱与 7 项微工具（httpd/proxy/qr/fetch/json/kv/notify）、Go 层安全反代与受控 WebSocket、管理端 SSE、流式大文件上传下载、轻量网络探活（TCP/DNS/WOL/TLS）、配置表单/模板、动态监听、web_ui.device_action 声明式设备插槽、Multi-call 复用、只读 host_api（plugins:read / traffic:read / dns:read / system:read）、SSE 事件、冷启动 DNS 回退与 wan_changed 事件、Web 会话持久化、USB 扩展存储（Beta）及 $RPKG_USB_DATA_DIR、原生 DNS/REDIRECT 与离线 dev 调试验证。适用于插件开发者与社区移植。
---

# ZTEPlus `.rpkg` 插件适配指南（v2.4 / RPKG v1.2）

在 ZTEPlus 仓库根目录工作，遵守 [AGENTS.md](../../AGENTS.md)。公开仓库、示例与测试只放通用合规代码与合成数据，绝不提交真实凭据、私有配置或第三方闭源二进制。

完整规范见 [RPKG v1 契约](../../docs/design/RPKG-V1.md) 与 [插件目录说明](../../plugins/README.md)。

---

## 1. 选型与快速分诊

> **架构首选原则（省闪存与内存）**：路由器 `/Plugin` 闪存与物理内存极其宝贵。凡属 **Web 面板、光猫/NAS/内网服务反代伴侣（含受控 WebSocket）、管理端实时推送看板（SSE）、USB 局域网快传、流量/DNS/设备/TLS/端口监控告警、WOL、二维码/TOTP、Webhook/DDNS/通知联动、定时周报与归档** 场景，**优先采用 `arch: "any"` + 官方统一公共底座（`zteplus-box v2.6.0+`）的 `4–20 KiB` Lua / 微工具形态**；**仅当**需要内核级/高性能数据面（如 `AF_PACKET`/BPF、`tc`/Netlink、`TUN`/WireGuard/Tailscale/代理转发内核）或封装既有闭源/重型静态二进制时，才单独编译原生 Go/C 二进制。

| 目标形态 | 参考示例 | 关键清单字段 |
|---|---|---|
| 社区免编译轻量插件（**绝对首选，4–20 KiB**） | [lua-starter](../../plugins/lua-starter/README.md)、[zteplus-plugin-box](https://github.com/MiohalationM/zteplus-plugin-box) | `arch: "any"` + `requires_pkg` 指向 `zteplus-box (>= 2.6.0)`（仅用基础能力可写 `>= 2.5.0`），直接复用底座内置 `lua`（Lua 5.1 安全沙箱，含 Go 层安全反代 `proxies`/`set_proxy`［支持显式 `websocket`］、管理端 SSE `sse`/`sse_publish`、32 KiB 固定缓冲流式上传与 Range 下载 `uploads`/`file_*`、完整 `zte.host` 只读桥与 SSE、`zte.net` 探活/WOL/TLS、`zte.qr`、`zte.fs` USB/tmpfs、`zte.crypto` TOTP、`zte.util` gzip）及 `httpd`/`proxy`/`qr`/`fetch`/`json`/`kv`/`notify` 微工具，免编 Go 零体积膨胀 |
| 官方纯 Go 零依赖完整插件（含原生界面） | [zteplus-plugin-lan-speed](https://github.com/MiohalationM/zteplus-plugin-lan-speed)、[zteplus-plugin-ddns](https://github.com/MiohalationM/zteplus-plugin-ddns) | `applet/` + `bin/<id>.xz` + `bin/run.sh`（`-format tar`、`xz --lzma2=dict=2MiB --check=crc32`）、`web_ui.port`/`auto_port` + `ui-starter` SDK、`actions`、`mcp.expose_status` |
| 共享运行时包（Multi-call Box / 统一底座） | `zteplus-box`（见 `tools/multicall_box/README.md`） | `kind: "runtime"`, `entry_mode: "xz_runtime"`；禁止声明 `privileged`、`network`、`requires_pkg`、`web_ui` |
| 薄壳复用插件（`-shared.rpkg`） | `tools/multicall_box/build_box.py --emit-shims` | `requires_pkg`（或 `optional: true` 软复用）、`<id>-arm64-shared.rpkg` / `<id>-any-shared.rpkg`（约 `6 KiB`） |
| 定时任务插件（空闲 0 RAM，周报/归档/传感器） | `rpkg init -template script` | `kind: "task"`, `schedule`（`@every 30s`–`168h` 或 5 段 cron）、`restart: "never"`；可按需搭配只读 `host_api`（`traffic:read` / `dns:read` / `system:read`）与 `$RPKG_USB_DATA_DIR` 实现周度汇总、USB 归档导出或 Prometheus/HA 指标上报 |
| 特权只读观测 / 抓包诊断插件（纯 Go 零依赖） | [zteplus-plugin-net-capture](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `privileged: true` + `AF_PACKET`/BPF、`memory_mb: 64` + `cpu_affinity: non_cpu0`、解压到 `${RPKG_RUNTIME_DIR}/cache/`、纯内存零闪存写入 |
| 特权 `tc` / `mangle` 智能流控插件（纯 Go 零依赖） | [zteplus-plugin-smart-qos](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `privileged: true` + `stop` 清理钩子、仅写 `mangle FORWARD` 最高字节 `0xff000000` 避开 CSP/ZTEPlus 标记、纯 Go Netlink `fq_codel` 挂载与回退 |
| 特权 TUN 回家 / 异地组网插件 | [zteplus-plugin-wireguard](https://github.com/MiohalationM/zteplus-plugin-wireguard)、[zteplus-plugin-tailscale](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `privileged: true` + `network.net_up`/`net_down`、独立仓库与 `go.mod`（不污染宿主 `src/zteplus/go.mod`）、接口级转发保护 FFE |
| 纯静态页面（零进程） | [home-note](../../plugins/home-note/README.md) | `kind: "page"`, `arch: "any"`, **仅允许** `web_ui.static_dir`（禁止 `entry`/`port`/`auto_port`/`unix_socket`） |
| 原生风格无框架界面模板 | [ui-starter](../../plugins/ui-starter/README.md) | `/api/v1/rpkg-sdk/theme.css` + `bridge.js`（亮暗主题同步、无缝画布、自动高度、`context()` / `toast()`） |
| 现成静态二进制 + 原生配置文件 | [ddns-go](../../plugins/ddns-go/README.md) | `entry`, `ui-schema.json` + `templates/` 或 `config_files`, `web_ui.port`/`auto_port` |
| 按需局域网诊断服务 | [iperf3](../../plugins/iperf3/README.md) | `restart: "never"`, `network.lan_ports` |
| 网关穿透与单端口泛域名入口 | [zteplus-plugin-ssh-tunnel](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | `min_host_version: "2.2.0"`、`host_api: ["plugins:read", "events:sub"]`、`web_ui.unix_socket: true`、三步引导向导 + 单端口泛域名反代（`*.<base_domain>`，严格 `Host` 匹配 + 拦截 `/api/v1/mcp` 与 `/api/v1/ha`）、ED25519 优先主机密钥协商 |
| 组播转单播与声明式设备页快捷插槽 | [zteplus-plugin-mcast-relay](https://github.com/MiohalationM/zteplus-plugin-mcast-relay) | `web_ui.unix_socket: true` + `web_ui.device_action`（联网设备弹窗「推送组播」快捷按钮）、`host_api: ["devices:read", "summary:write"]`、按需加退组与定向 UDP 推送 |
| 原生 DNS 接管插件（`dns_port` / `auto_dns_port`） | [zteplus-plugin-home-dns](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `network.dns_port` 或 `auto_dns_port`（UDP+TCP）、优先复用宿主 `RPKG_UPSTREAM_DNS`（`v2.0.1+`）防环路、分设备/全屋作用域与异常毫秒回落 |

---

## 2. RPKG v1.1 / v1.2 清单与运行时能力

1. **版本门禁与共享运行时**：
   - `min_host_version`：可选 `X.Y.Z`（如 `"2.1.0"`；凡声明 `host_api: ["plugins:read"]` 的插件须设 **`"2.2.0"`**，因旧版宿主校验器不识别该权限）；宿主版本低于要求时拒绝安装（`ErrIncompatibleHost`）。
   - `kind: "runtime"`：官方统一公共组件 / 共享二进制运行时包（如 `zteplus-box`，亦允许社区按需发布自有运行时），仅支持 1 级扁平依赖（禁止嵌套 `requires_pkg`，亦禁止 `privileged`、`network`、`web_ui`）。
   - `requires_pkg`：`{ "id": "zteplus-box", "min_version": "2.6.0", "repo": "MiohalationM/zteplus-plugin-box", "optional": false }`（仅用 v1.0 基础能力亦可写 `>= 2.5.0`）。
     - `optional: false`（默认）：严格轻量版依赖；运行时缺失、版本不满足、所在 USB 卷未挂载或被隔离时拒绝启动并报告 `missing_dependency`，安装/市场接口返回结构化 **`409 Conflict` JSON**（`error: "runtime_outdated"`，附 `required_id`、`required_min_version`、`installed_version`、`required_repo` 供控制台链式升级），且运行期间阻止卸载被引用的运行时（`depended_by` / `ErrDependencyInUse`）。
     - `optional: true`：软复用；运行时存在且兼容时自动注入 `RPKG_DEP_DIR` / `RPKG_DEP_BIN`，缺失时无报错回退插件自身逻辑。
   - `entry_mode: "xz_runtime"`：将 `<entry>.xz` 压缩包留在闪存，由宿主按 SHA-256 一次性解压到 `tmpfs` `${RPKG_RUNTIME_DIR}` 上级的 `.exec-cache/<sha256>/` 目录实现零拷贝复用（按硬件档位限额：`compact 16 MiB` / `standard 48 MiB` / `pro 72 MiB` / `ultra 96 MiB`，始终保留 `8 MiB` `tmpfs` 余量，压力下自动回收已停止插件缓存；需 `entry` 非空；`v2.2+` 空间预检不再重复叠加 `xzSize`）。**注意**：面向 USB 扩展存储的大体积独立核心（如解压后 `> 20 MiB`）建议保持默认 `entry_mode: "extract"` 而非 `xz_runtime`，以便在 `ext4` 等可执行分区原生直跑、零占用内存 `.exec-cache`。
2. **硬件、能力与存储门禁（`requires`）**：
   - `requires.min_ram_mb`（`0..4096`）：低于宿主机内存时拒绝安装。
   - `requires.capabilities`（最多 16 项，小写 `a-z0-9_`）：声明硬件/系统能力要求，宿主开启能力检查时自动拦截不兼容机型。
   - `requires.storage`：`"any"`（默认）/ `"usb_preferred"` / `"usb_required"`（详见第 5 节 USB 外接存储）。
3. **空闲 0-RAM 定时任务、`reload` 与存活探针**：
   - `schedule`（仅限 `kind: "task"`）：支持 `@every <dur>`（`30s`–`168h`）或标准 5 段 cron（`min hour dom month dow`），由宿主按期拉起并在完成后退出，空闲不占常驻内存；状态面板与 MCP 暴露 `last_run_at`、`last_run_ok`、`next_run_at`。
   - `reload`：设为 `"sighup"`（向主进程发送 `SIGHUP`）或包内相对脚本路径，配置变更时无痛热重载。
   - `healthcheck`（仅限 `kind: "service"`）：支持 `http_path`（必须以 `/` 开头且依赖启用 `web_ui` 后端）、`interval_s`（`10..300`，默认 `30`）、`timeout_s`（`1..15`，默认 `3`）、`retries`（`1..10`，默认 `3`）；未填 `http_path` 时探测已激活的 `web_ui` / DNS / REDIRECT 监听端口。宿主输出 `health_state`（`healthy` / `unhealthy`）。
4. **宿主回环 API（`host_api` Scopes）**：
   - 宿主注入 `RPKG_HOST_API`（基础地址）、`RPKG_NOTIFY_URL`（等同 `$RPKG_HOST_API/notify`）与每实例随机 `RPKG_HOST_TOKEN` / `RPKG_NOTIFY_TOKEN`（停止后自动吊销）。
   - 支持最小权限声明 `host_api`：
     - `notify`：`POST $RPKG_HOST_API/notify`（默认签发；`{"title","message","level":"info|warn|error","key"}`，正文严格 `≤ 4 KiB` 纯文本、无附件），复用宿主 Bark/Telegram/PushPlus/Server酱/Webhook 渠道。**仅在真实状态跃迁时发送**，发请求前先释放锁、设 `5–8s` 超时并禁用代理（`Transport: &http.Transport{Proxy: nil}`）。
     - `devices:read`：`GET $RPKG_HOST_API/v1/devices` 获取局域网设备快照。
     - `network:read`：`GET $RPKG_HOST_API/v1/network` 获取网络状态快照（含 `model`、`lan_ip`/`lan_cidr`/`wan_iface`、`ports`、`radios` 及检测到 EasyMesh 时的只读 `mesh` 子路由拓扑）。
     - `events:sub`：`GET $RPKG_HOST_API/v1/events` 订阅宿主 SSE 事件（30s 心跳）。支持的事件主题：既有 `device_online`、`device_offline`、`wan_changed`，以及新增 `pcdn_alert`、`device_new`、`health_alert`、`day_rolled`（时钟未同步期间宿主不发误报 `day_rolled`）。**`wan_changed` 标准信封**为 `{"type":"wan_changed","time":"...","payload":{"iface":"ppp0","up":true}}`（消费端应同时兼容 `payload` 嵌套与扁平字段，收到 `up != false` 时触发防抖后的立即重连/同步，而非傻等轮询周期）。
     - `summary:write`：`POST $RPKG_HOST_API/v1/summary` 上报纯内存短状态文本（≤ `256` 字符）与最多 `6` 个键值对指标（供面板卡片与 MCP 展示；MCP 读取时强制经过 `rpkghost.SanitizeMCPSummary` 脱敏并屏蔽敏感键）。
     - `plugins:read`（`v2.2 / RPKG v1.2` 新增，须设 `min_host_version: "2.2.0"`）：`GET $RPKG_HOST_API/v1/plugins` 返回 `{"plugins": [...]}`，仅包含严格脱敏的只读拓扑字段（`id`、`name`、`kind`、`running`、`state`、`web_ui_path`、`direct_ui_url`、`active_admin_port`、`lan_ports`），**绝不含**配置、密钥、令牌或公网 IP；适合 `ssh-tunnel v1.1.0` 等网关插件按机主勾选提供单端口泛域名入口（若直装到旧宿主遇到 `403`/`404` 应优雅降级为不支持自动发现而不报错中断）。
     - `traffic:read`（只读）：`GET $RPKG_HOST_API/v1/traffic/summary`（返回 `{"ok": true, "traffic": ...}`）与 `GET $RPKG_HOST_API/v1/traffic/devices?days=7&daily=0|1`（`days` 钳制 `1..30`，默认 `7`；`daily=1` 或 `true` 返回按日明细，返回 `{"ok": true, "report": ...}`）。非常适合零常驻内存 `task` 周报/月报与 Prometheus/HA 传感器插件（旧宿主遇到 `403`/`404` 应优雅降级）。
     - `dns:read`（只读）：`GET $RPKG_HOST_API/v1/dns/stats` 返回 `{"ok": true, "dns": ...}`（对应 `DNSPublicStats`）。**隐私边界硬约束**：仅返回聚合计数（`day`、`queries_today`/`blocked_today`/`failed_today`、`queries_total`/`blocked_total`/`failed_total`、`block_rate`）、上游健康与 P50/P95 延迟（`upstreams`）及按设备计数（`top_devices`: `mac`/`queries`/`blocked`/`failed`）；**绝不返回任何域名**（不含 `top_blocked`、`top_queried`、`top_failing` 或单客户端查询/拦截域名记录）。
     - `system:read`（只读）：`GET $RPKG_HOST_API/v1/system/health` 返回 `{"ok": true, "health": ...}` 只读系统健康快照（CPU、内存、温度、conntrack、闪存余量等，适合健康巡检与 HA/Prometheus 采集任务）。
   - **冷启动回环 DNS 回退（`127.0.0.1:$RPKG_DNS_PORT`，默认 `1054`）**：中兴路由器冷启动初期 `/etc/resolv.conf` 可能短暂指向 `[::1]:53`（`connection refused`），而 ZTEPlus 本地加密 DNS `:1054` 已就绪。所有需要解析外部域名的插件（如 `ddns`、`ssh-tunnel`、`home-dns` 等），在纯 Go 标准库 `http.Transport.DialContext` 中应在系统解析失败后立即回退至限时 `net.Resolver{PreferGo: true}` 直连 `127.0.0.1:<RPKG_DNS_PORT|1054>`（无需任何第三方依赖，防止冷启动死等 DNS 超时）。
5. **动态监听（零端口冲突）**：
   - 静态端口与动态分配互斥；动态端口范围 **`18000–19999`**，由宿主在启动前分配并注入环境变量（与静态端口自动避让）：
     - `web_ui.auto_port: true` → `RPKG_ADMIN_PORT`（`127.0.0.1:<port>`）
     - `web_ui.unix_socket: true` → `RPKG_ADMIN_SOCKET`（`${RPKG_RUNTIME_DIR}/ui.sock`）
     - `network.auto_dns_port: true` → `RPKG_PLUGIN_DNS_PORT`（UDP+TCP 同端口）
     - `network.auto_redirect_tcp: true` → `RPKG_REDIRECT_TCP_PORT`
     - `network.auto_redirect_udp: true` → `RPKG_REDIRECT_UDP_PORT`
   - MCP `router_status(include_plugins=true)` 在对应端口非零时输出 `active_admin_port`、`active_dns_port`、`active_redirect_tcp`、`active_redirect_udp`。
6. **路由器语义 UI 表单与 SDK 增强**：
   - `ui-schema.json` 除基础字段（`text`/`number`/`integer`/`bool`/`boolean`/`select`/`secret`/`password`/`textarea`/`address`/`port`）外，新增路由器语义类型：
     - `device`（单设备选择器）、`devices`（多设备选择器）、`interface`（网络接口）、`usb_path`（USB 存储路径）。
   - `window.ZTEPlusSDK` 新增：
     - `ZTEPlusSDK.context(force)`：拉取 `GET /api/v1/rpkg-sdk/context`（返回 `version`、`lan_bridge`、`lan_cidr`、`hw_tier`、`vendor`、`usb_present`、`usb_connected`）。
     - `ZTEPlusSDK.toast(message, tone)`：通过同源 `postMessage`（`zteplus-rpkg-toast`）调用宿主统一轻提示。
   - **声明式宿主界面插槽（`web_ui.device_action`，`v2.3.5+`）**：
     - 插件严禁直接修改宿主 DOM 或向宿主页面注入脚本，仅允许在 `manifest.json` 声明挂载宿主预留的标准插槽。
     - 声明 `web_ui.device_action: { "label": "推送组播", "path": "/#mac={mac}" }`（`label` ≤ `32` 字符；`path` 可选，默认 `/#mac={mac}`，仅允许 `/` 或 `#` 开头的相对路径，支持 `{mac}`、`{ip}`、`{name}` 自动 URL 编码，推荐放入 `#` 片段避免设备标识进入服务端日志）后，宿主在插件已安装且可用时于「联网设备」弹窗自动渲染统一风格快捷按钮并通过隔离 `iframe` 打开对应路由；插件停用或卸载时宿主界面零残留（`kind: "page"` 纯静态页亦可配合 `static_dir` 使用）。
7. **既有核心能力（保持兼容）**：
   - **零牢笼热加载**：不做空 `chroot`，插件安装/更新/启停/配置/卸载绝不重启路由器或 ZTEPlus 面板；`stdout`/`stderr` 自动进 64 KiB（Lite 16 KiB）内存日志环。
   - **配置机制与模板引擎**（`src/zteplus/internal/rpkg/template.go`）：`ui-schema.json` + `templates/` 渲染至 `${RPKG_CONFIG_DIR}/`（仅顶层 `{{ .key }}`、`if`/`if not`/`else`/`end`、`default`、`json`/`yamlQuote`；不支持 `{{- -}}`、`range`、`with`、`else if`、嵌套字段）；也可并用 `config_files` + `defaults/` 提供原始 YAML/JSON/TOML 编辑。
   - **生命周期与双核调度**：`unless-stopped` 开机自启（保存配置保留用户显式关闭的 `autostart: false`）、`stop` 清理钩子（5s 超时）、`cpu_affinity`（`auto` / `non_cpu0` / `0..15`；双核路由器重负载建议 `non_cpu0` 避开 CPU0 `NET_RX` 软中断）。
   - **脚本服务 API**：完整版 `POST /api/v1/rpkg/script` / Lite `POST /api/slot/script`。
   - **原生网络层**：首次安装无冲突时默认 `lan`（跳过豁免与 `direct_clean` 设备），冲突则安全默认 `off`；`RPKG_UPSTREAM_DNS` 注入无环路回环解析入口（优先复用宿主优选 DoT/DoH 与 LRU 缓存）；`network.redirect_cidrs`（最多 16 个非 `/0` CIDR）按目标网段接管，保持非目标流量 FFE 硬件直通；`privileged: true` + `net_up`/`net_down` **严禁改全局 `ip_forward`**（仅改接口级 `forwarding=1`、`rp_filter=0`），链名 `ZTEPLUS_PLUG_<ID>_*` 兼容 `iptables 1.4.13`（用 `-m state --state RELATED,ESTABLISHED`，勿用 `-m conntrack` / `-w` / `--comment`）。
   - **闪存与紧闪存原地升级**：局域网访问绑定 `${RPKG_LAN_IP}`；可再生缓存放 `${RPKG_RUNTIME_DIR}/cache`；`.xz` 务必使用 `xz -9e --lzma2=dict=2MiB --check=crc32` 防解压 OOM；严守 `/Plugin ≥ 2.5 MiB` 底线。空间不足双槽时宿主在 `tmpfs` 全量备份后原地升级，启动失败自动回滚。
   - **只读 MCP 与自定义图标**：`mcp.expose_status: true` 暴露 `plugin_status_<id>(include_logs)`（含 `health_state` 与脱敏 `runtime_summary`，停机/崩溃/`waiting_usb`/`usb_detached` 仍可查）；可选 `icon`（`.png`/`.webp`/`.jpg`/`.jpeg`/`.svg`，≤ `64 KiB`）。
   - **Lite 单槽约束**：目标 `armv5` 静态 EABI5 软浮点，包体 ≤ `4 MiB`、展开 ≤ `8 MiB`、内存 ≤ `32 MiB`，推荐 `-format tar -xz-entry`。

---

## 3. 开放社区通用运行时开发规范（`zteplus-box v2.6.0+`，唯一官方统一底座）

为解决嵌入式路由器闪存与内存紧张问题，官方提供**唯一统一公共底座** [**`zteplus-box v2.6.0+`**](https://github.com/MiohalationM/zteplus-plugin-box)（`~3.34 MiB` `.rpkg` / `11.44 MiB` raw，9 款官方插件 + 8 个社区通用命令，一次安装全员共用，避免双底座并存占满紧凑机型 `16 MiB` tmpfs `.exec-cache`；现有 `v2.2+` / `v2.3.5+` 面板原生支持一键自动链式安装与升级，社区插件免白名单审核，完整保留独立进程与 `cgroup` 隔离）。

1. **统一底座入口模板**（见 [`plugins/lua-starter/`](../../plugins/lua-starter/)，`arch: "any"`，单包约 `4 KiB`）：
   - `manifest.json` 统一声明 `requires_pkg: { "id": "zteplus-box", "min_version": "2.6.0", "repo": "MiohalationM/zteplus-plugin-box" }`（若仅用基础能力可写 `"2.5.0"`），同时 `bin/run.sh` 依次探测 `$RPKG_DEP_BIN` 与 `$RPKG_SHARED_BOX`：
     ```sh
     #!/bin/sh
     set -eu
     for rt in "${RPKG_DEP_BIN:-}" "${RPKG_SHARED_BOX:-}"; do
       if [ -x "$rt" ] && "$rt" --has lua >/dev/null 2>&1; then
         exec "$rt" lua "$RPKG_PKG_DIR/app/main.lua"
       fi
     done
     echo "需要安装官方公共组件 zteplus-box (>= 2.6.0)" >&2
     exit 1
     ```
2. **Layer 1 · 7 个零脚本微工具（纯 Shell / 静态页 / 光猫伴侣插件直接调用）**：
   - `httpd`：托管 `RPKG_ADMIN_SOCKET`（`0600`）或 `127.0.0.1:$RPKG_ADMIN_PORT` 静态页 + `/health` + `/api/config` 原子 JSON 配置读写；
   - `proxy`：托管 `RPKG_ADMIN_SOCKET` 安全反向代理（`--target http(s)://lan-host --prefix / --strip-prefix --rewrite-host --cookie-jar --websocket --insecure-tls`），**严格限私网 RFC1918/CGNAT/ULA**、拨号前二次校验解析 IP 防 DNS Rebinding、剥离浏览器 `Cookie`/`X-CSRF-Token` 与上游 `Set-Cookie`（可选隔离内存 `CookieJar` 上限 64 条）、强制拦截宿主 `:9099`、`$RPKG_HOST_API` 及 `/api/v1/mcp`、`/api/v1/ha`（含多轮编码与路径穿越），32 KiB 缓冲池防 OOM，响应超限返 `502` 或中止分块流（绝不静默截断）；`--websocket` 默认关闭，显式开启后每进程最多 2 条并发、握手 10s / 空闲 120s / 最大存活 30min；
   - `qr`：纯 Go ISO/IEC 18004 二维码生成器（V1–V10，最长 271 字节，支持原始 SVG 与 CSP 安全 `-data-uri`）；
   - `fetch`：内置系统 CA、冷启动本机 DNS（`127.0.0.1:$RPKG_DNS_PORT|1054`）自动回退、代理环境变量与 4 MiB 上限的 HTTPS 客户端（禁止直连 `$RPKG_HOST_API` / `$RPKG_NOTIFY_URL` 回环端口）；
   - `json`：JSON 查询 / 改写 / 删除 / 格式化（替代 `jq`）；
   - `kv`：限域 `${RPKG_DATA_DIR}/kv.json` 原子键值存储（含空间底线校验）；
   - `notify`：一行调用宿主通知中心（`POST /notify`，支持 `--title` / `--message` / `--level` / `--key`，并向后兼容 `--body` / `--event`）或更新插件状态摘要。
3. **Layer 2 · 安全沙箱 Lua 5.1 引擎（`lua <entry.lua>`）**：
   - 全局对象 **`zte`**（运行时 `v1.1.0` 完整能力集）：
     - **`zte.http`**：
       - `serve_admin(opts)`：监听 `RPKG_ADMIN_SOCKET` / `RPKG_ADMIN_PORT`；`web_dir` 静态文件、**`proxies` 反向代理前缀表**（支持显式 `websocket = true`，默认关闭）、**`sse` 管理端实时广播路径**（如 `"/api/events"`，20s 心跳、写超时 5s、最多 4 客户端第 5 个返 `503`、每客户端队列深 1 丢旧保新、单条 ≤ 4 KiB）、**`uploads` 流式大文件上传路由**（`target: "data"|"usb"|"runtime"`，支持 `multipart/form-data`［最多 32 个 part，失败自动清理残留文件］与 raw `PUT`/`POST`，32 KiB 固定缓冲直写落盘 + SHA-256，上限 data 8 MiB / runtime 16 MiB / usb 512 MiB，空间不足返 `507`，自动注入 `req.upload` 与 `req.form`）均在 Go 层处理不阻塞 Lua VM；Lua 响应支持返回 `{ file_data | file_usb | file_runtime | file_pkg, download_name? }`（文件内容不进入 Lua，由 Go 直接传输并原生支持 `Range` 断点续传）；
       - `set_proxy(prefix, opts_or_nil)`：运行时动态挂载/更新/卸载 `serve_admin` 的 Go 层安全反代前缀（最多 8 个，禁占 `/health`；卸载时自动断开活跃 WebSocket）；
       - `sse_publish(data, event?)` / `sse_clients()`：非阻塞广播字符串或 JSON 表到管理端 SSE 客户端，或查询当前订阅客户端数；
       - `serve_lan(port, opts)`：仅绑定 `RPKG_LAN_IP:<port>` 并校验局域网同网段来源（支持 `web_dir`/`uploads`/`file_*` 下载，禁止挂载 `proxies` 与 `sse`）；
       - `fetch(url_or_opts)`：复用引擎级 `http.Transport`（空闲上限 4 / 每主机 2），默认 15s/上限 60s，默认 4 MiB/上限 8 MiB，内置冷启动 `:1054` DNS 回退并禁止直连 `$RPKG_HOST_API` 回环端口；
     - **`zte.host`**（对齐宿主 `v2.3.9+` 只读与事件桥，令牌不向 Lua 明文暴露；注意返回真实宿主信封如 `{ok, devices}` / `{ok, traffic}` / `{ok, report}` / `{ok, dns}` / `{ok, health}`）：
       - `devices()`、`network()`、`plugins()`、`traffic()`、`traffic_devices(days?, daily?)`、`dns()`、`system()`；
       - `on_event(fn)`：订阅宿主 `/v1/events` SSE 事件（自动退避重连，上限 8 个监听器，最后一个退订时立即断开上游流并清理连接）；
       - `notify(title, message, level?, key?)`（支持表参数 `{ title, message, level, key }` 及兼容旧 `body`/`event`）、`summary(text, metrics?)`（最多 6 组摘要指标）；
     - **`zte.net`**（纯 Go 探活，禁原始套接字与 `$RPKG_HOST_API` 回环端口）：
       - `dial_tcp(host, port, timeout_ms?)`、`probe_tcp(targets, timeout_ms?)`（1–16 目标，Go 4 并发协程池，Lua 侧同步等待结果）、`resolve(host, qtype?, timeout_ms?)`（`A`/`AAAA`/`CNAME`/`TXT`，上限 32 条，自动 `:1054` 回退）、`wol(mac, broadcast?)`、`tls_info(host, port?, timeout_ms?)`；
     - **`zte.qr`**：`svg(text)`、`data_uri(text)`（V1–V10，≤ 271 字节，不将输入拼接到属性）；
     - **`zte.fs`**：
       - 持久化数据区：`read_data` / `write_data` / `remove_data` / `list_data` / `read_pkg`（`os.Root` 强限域，写前校验 `/Plugin ≥ 2.5 MiB`）；
       - USB 隔离数据区（`$RPKG_USB_DATA_DIR`）：`usb_available()` / `read_usb` / `write_usb` / `remove_usb` / `list_usb`（写前强制校验 `≥ 64 MiB` 底线）；
       - 易失内存临时区（`$RPKG_RUNTIME_DIR`，零闪存磨损）：`runtime_available()` / `read_runtime` / `write_runtime` / `remove_runtime` / `list_runtime`（写前强制校验 `≥ 8 MiB` 底线）；
     - **`zte.kv`**：`get` / `set` / `del` / `all`（原子 `0600` 落盘 `RPKG_DATA_DIR/kv.json`）；
     - **`zte.crypto`**：`sha256`、`md5`、`hmac_sha256`、`hmac_sha1`、`base64_encode`、`base64_decode`、`random_hex`、`totp(secret, time_sec?)`、`totp_verify(secret, code, window?, time_sec?)`（RFC 6238，恒定时间比对）；
     - **`zte.util`**：`url_encode`、`url_decode`、`html_escape`、`gzip_encode`（≤ 4 MiB）、`gzip_decode`（≤ 8 MiB 防压缩炸弹）；
     - **`zte.json`**（`encode`/`decode`）、**`zte.timer`**（`every`/`after`，上限 16 个）、**`zte.env`**（白名单 `RPKG_*` 含 `RPKG_USB_AVAILABLE`）与限域 `require("mod")`（仅限 `${RPKG_PKG_DIR}` 内 `.lua`）。
   - **沙箱硬性红线**：默认禁用 `io`、`debug`、`package`、`dofile`、`loadfile`、`load`、`loadstring`、`os.execute`、`os.remove`、`os.rename`、`os.getenv`、`os.exit`（保留 `os.time`/`date`/`clock`/`difftime`）；单事件循环串行调度回调，单次调用带超时上下文（死循环自动中止），默认应用 `GOMEMLIMIT=22MiB` 与 `GOMAXPROCS=1`；代理（含 WebSocket）、管理端 SSE 与大文件流式传输在 Go 层执行且不阻塞 Lua 事件循环。

---

## 4. Multi-call 官方公共组件复用（`applet/` + `zteplus-box` + `-shared.rpkg` + `zteplus-compact`）

1. **Go 插件源码约定（零侵入复用）**：
   - 将插件全部核心逻辑放在 `applet/` 包中，导出 `func Main()`（内部使用局部 `flag.NewFlagSet(...)` 解析参数，**严禁**全局 `init()` 注册 `flag` 或修改全局状态导致多 applet 合并冲突）；
   - 将 `cmd/<id>/main.go` 保持为 3 行薄壳入口，直接调用 `applet.Main()`；
   - 轻量版 `bin/run.sh` 按 `tools/multicall_box/build_box.py` 生成的优先级依次解析运行时：
     ```sh
     # 1. manifest.requires_pkg 声明的显式共享运行时
     if [ -n "${RPKG_DEP_BIN:-}" ] && [ -x "$RPKG_DEP_BIN" ] && "$RPKG_DEP_BIN" --has <id> >/dev/null 2>&1; then
       exec "$RPKG_DEP_BIN" <id> "$@"
     fi
     # 2. 宿主环境注入的独立共享运行时盒子（如 zteplus-box）
     if [ -n "${RPKG_SHARED_BOX:-}" ] && [ -x "$RPKG_SHARED_BOX" ] && "$RPKG_SHARED_BOX" --has <id> >/dev/null 2>&1; then
       exec "$RPKG_SHARED_BOX" <id> "$@"
     fi
     # 3. 紧凑版宿主内置 Multi-call applet（zteplus-compact）
     if [ -n "${RPKG_BUILTIN_BOX:-}" ] && [ -x "$RPKG_BUILTIN_BOX" ] && "$RPKG_BUILTIN_BOX" --applet --has <id> >/dev/null 2>&1; then
       exec "$RPKG_BUILTIN_BOX" --applet <id> "$@"
     fi
     # 4. 独立回退（若同时携带 <id>.xz 则解压执行，否则报错提示安装 zteplus-box）
     ```
2. **轻量版 `-shared.rpkg` 命名与市场链式安装**：
   - Release 中可同时上传 `<id>-arm64.rpkg`（独立版备用）与 `<id>-arm64-shared.rpkg` / `<id>-any-shared.rpkg`（轻量版，纯 Go 官方插件实测约 `9–30 KiB`，保持相同 `manifest.id`）；
   - 当插件 `applet/` 代码升级依赖新版 `zteplus-box` 时，务必同步提升 `requires_pkg.min_version`（如 `"2.5.0"`）并递增 `revision`：ZTEPlus `v2.2+` 市场会据此返回 `shared_runtime_repo` / `shared_package_id` / `standalone_package_id` 并在缺组件或版本过旧（`409 runtime_outdated`）时自动引导用户「先装/升官方公共组件 → 再装轻量版」；
   - 备份恢复配方与自动更新队列都会把 `kind: "runtime"` 排在首位，确保公共组件先于依赖插件完成恢复与升级。
3. **使用 `tools/multicall_box/build_box.py` 构建**：
   ```sh
   # 打包为 RPKG v1.1 共享运行时包（kind=runtime, entry_mode=xz_runtime，含 9 插件 + 社区运行时）+ 薄壳 run.sh 示例
   python3 tools/multicall_box/build_box.py \
     --plugins-dir /path/to/plugins \
     --applets all \
     --arch arm64 --xz \
     --version 2.5.0 \
     --pack-rpkg /tmp/zteplus-box-arm64.rpkg \
     --emit-shims /tmp/zteplus-shims \
     --out /tmp/zteplus-box-arm64

   # 为小闪存机型将纯标准库 applet 编译进 zteplus-compact（不污染主仓源码与 go.mod）
   python3 tools/multicall_box/build_box.py \
     --plugins-dir /path/to/plugins \
     --compact-host-src src/zteplus \
     --applets ddns,home-dns \
     --arch arm64 --xz \
     --out /tmp/zteplus-compact-arm64
   ```
   - 离线验证构建脚本：`python3 -m unittest discover -s tools/multicall_box -v`。

---

## 5. Web UI 登录态隔离与账号会话持久化规范

反向代理 `/api/v1/rpkg-ui/<id>/`（`src/zteplus/internal/rpkghost/webui.go`）会**强制剥离请求中的 `Cookie`、`X-CSRF-Token` 与响应中的 `Set-Cookie`**。这是硬性安全红线：避免第三方插件读取或覆盖 ZTEPlus 面板自身的管理员 `zteplus_session` Cookie。

若插件需要登录第三方账号（OAuth / 扫码登录 / 网盘 / 媒体服务 / Tailscale / Home Assistant），请按以下 **3 种合规模式**选型：

1. **推荐 — 服务端持久化到 `${RPKG_DATA_DIR}`（或 `secret: true` 配置字段）**：
   - 将 OAuth Refresh Token、第三方 Cookie 或会话文件以 `0600` 权限写入 `${RPKG_DATA_DIR}`（或通过 `ui-schema.json` 标记 `secret: true`）。
   - 优势：跨手机/PC/浏览器一致生效、路由器重启不丢失、卸载插件自动清理，且**不会**被导出进明文 `.zteplus` 备份配方。
2. **浏览器端令牌（`Authorization: Bearer` + 分命名空间 `localStorage`）**：
   - 同源反代会保留 `Authorization` 请求头；插件前端可将自身业务令牌存入带唯一前缀的 `localStorage`（如 `rpkg:<id>:token`）。
   - 注意：切勿把高权限长期凭据仅存于共享源的 `localStorage`，且勿使用无前缀通用键名避免与其他插件冲突。
3. **未改造的第三方 Cookie 型 Web 应用**：
   - 若上游闭源/开源 Web 应用强依赖原生 `Cookie`/`Set-Cookie` 登录态且不愿改写，请在 `manifest.json` 的 `network.lan_ports` 中声明 `web_ui.port`（如 `"8088/tcp"`），引导用户点击宿主提供的 **`direct_ui_url`** 局域网直连新窗口打开，让上游应用保有独立源与原生 Cookie。

---

## 6. CSP 与零路由器本地开发工作流（`rpkg init` / `rpkg dev`）

1. **严格 CSP 与静态页约束**：
   - 宿主（含 `rpkg dev`）统一执行 `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'`。
   - **严禁**在 `web/index.html` 中写内联 `<script>...</script>` 或内联事件属性（如 `onclick="..."`）；所有前端逻辑必须放入独立同源 JS 文件（如 `web/app.js`）并通过 `<script src="./app.js" defer></script>` 加载。
   - 接入官方 UI SDK 时引入 `<link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">` 与 `<script src="/api/v1/rpkg-sdk/bridge.js" defer></script>`。
   - `kind: "page"` **必须**是纯静态页面（仅允许 `web_ui.static_dir`，不可设 `entry`、`port`、`auto_port` 或 `unix_socket`）。
2. **零路由器脚手架与本地联调**：
   ```sh
   export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
   out="$(mktemp -d)"
   (cd src/zteplus && go build -trimpath -o "$out/rpkg" ./cmd/rpkg)

   # 1. 初始化脚手架（模板：script | go | page | runtime；可选 -name / -out / -force）
   "$out/rpkg" init -template go -id my-plugin -name "My Plugin" -out "$out/my-plugin"

   # 2. 启动本地 Mock 宿主（零路由器依赖，内置同源反代、SDK、host_api、SSE 与严格 CSP）
   "$out/rpkg" dev -dir "$out/my-plugin" -listen 127.0.0.1:9098 -theme light
   ```
   - `rpkg dev` 同时支持 `-theme dark` 验收暗黑模式，可直接测试 `ZTEPlusSDK.context()`、`ZTEPlusSDK.toast()`、`$RPKG_HOST_API` 通知/汇总/SSE 事件及 CSP 违规拦截。

---

## 7. USB 外接存储（Beta）适配规范

- 在 `manifest.json` 通过 `requires.storage` 声明存储偏好：
  - `"any"`：默认，可装内置 `/Plugin` 或已绑定 USB 卷；
  - `"usb_preferred"`：存在已绑定 USB 卷时优先安装到外接存储，否则回退内置；
  - `"usb_required"`：强制要求已挂载且已绑定的 USB 存储卷（否则报 `ErrUSBRequired` / `ErrUSBUnavailable`）。
- 运行时环境变量：
  - `RPKG_STORAGE_TIER`：`"flash"`（内置）或 `"usb"`（外接）；
  - `RPKG_USB_DIR`：当前已绑定的 USB 活动目录（存在时注入，对 USB 插件为隔离插件根目录，对内置插件为活动卷挂载点）；
  - `RPKG_USB_DATA_DIR`：当前插件专属的隔离 USB 数据目录（`<usb_mount>/plugin-data/<plugin-id>`，权限 `0700`）。宿主仅在 USB 卷已绑定、经 `volume-id` / `os.OpenRoot` / 同设备 / 无符号链接核验可写且剩余空间高于 `64 MiB` 底线时自动注入（适用于 USB 插件、`task` 和声明 `requires.storage: "usb_preferred"` 的闪存 `service`，含其动作）；未绑定、只读、已弹出或空间不足时省略该变量。安全弹出会停止获配该目录的运行中插件，不影响无 USB 依赖的普通闪存服务。特别适合零常驻内存 `task` 插件（如每周汇总报表、历史归档导出器、Prometheus/HA 采集缓存），代码中务必先判空 `[ -n "${RPKG_USB_DATA_DIR:-}" ]`，切勿假设该目录恒存在或回退往内置 `/Plugin` 写大文件。
- **容量与底线**（`rpkghost/types.go`）：USB 插件上传上限 **`128 MiB`**、解压上限 **`256 MiB`**、USB 卷至少保留 **`64 MiB`** 剩余空间（严禁将大体积下载、媒体或索引写入内置 `/Plugin`）。
- **`noexec` 文件系统兼容**：在 FAT32 / exFAT / NTFS 或带 `noexec` 挂载选项的 USB 卷上，宿主会自动将入口程序（与 `actions` 可执行脚本）按 SHA-256 暂存至 `tmpfs` `.exec-cache/<sha256>/` 并赋予 `0755` 执行权限；插件内部若自解压或运行附属二进制，同样应先拷贝到 `${RPKG_RUNTIME_DIR}` 执行。
- **拔盘与安全弹出**：USB 卷拔出或管理员调用 `EjectUSB` 后，相关插件进入 **`waiting_usb`** 或 **`usb_detached`** 状态（MCP `plugin_status_<id>` 仍可只读诊断）；请优雅处理 `SIGTERM`，不要因挂载点暂失而破坏配置或向 `/Plugin` 回写大文件。

---

## 8. 便携备份配方兼容性（`.zteplus` Backup Recipe）

- ZTEPlus 备份与快照仅导出轻量无密配方 `PluginRecipe`（ID、版本、市场仓库、存储位置、网络作用域及非敏感 `values`），**绝不**导出二进制、内联脚本、原始配置文件或任何密钥；恢复时**不会**自动下载插件，仅记录 `pending_plugin_recipes` 供用户手动确认安装/应用。
- 开发者规范：
  - 所有密码、Token、API Key、Cookie、私钥等敏感配置项，**必须**在 `ui-schema.json` 标记 `secret: true`（或 `type: "secret"` / `"password"`）；
  - **版本升级绝不能把原本的 `secret` 字段降级为普通 `text` 字段**（宿主会拒绝把旧密文迁入非密文项，避免凭据被明文回显或意外导出）。

---

## 9. 打包、双端离线校验与上架社区市场

```sh
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
out="$(mktemp -d)"
(cd src/zteplus && go build -trimpath -o "$out/rpkg" ./cmd/rpkg)

# 1. 本地快速打包（可不签名直接本地测试）
"$out/rpkg" lint -dir "$plugin_dir" -main "$binary"
"$out/rpkg" pack -dir "$plugin_dir" -main "$binary" -out "$out/plugin.rpkg"

# 2. 公开发布前签名打包并做 Go + Python 双端交叉校验
"$out/rpkg" keygen -key "$out/dev.key" -pub "$out/dev.pub"
"$out/rpkg" pack -dir "$plugin_dir" -main "$binary" -key "$out/dev.key" -out "$out/plugin.rpkg"
"$out/rpkg" verify -in "$out/plugin.rpkg" -pub "$out/dev.pub"
python3 -I tools/verify_rpkg.py --in "$out/plugin.rpkg" --pub "$out/dev.pub"

# 3. 验证版本升级兼容性（递增 revision）
python3 -I tools/verify_rpkg.py --in "$out/plugin-v2.rpkg" --pub "$out/dev.pub" --current "$out/plugin.rpkg"
```

### 上架社区插件市场（去中心化 · 免审核）

ZTEPlus 面板「插件 → 探索市场」通过 GitHub 搜索 `topic:zteplus-plugin archived:false` 发现独立公开仓库并读取 `/releases/latest`（本地私有包可不打 Topic、不签名直接上传 `.rpkg`）。

1. **独立公开仓库与 Topics**：单仓单插件，填写 `Description`，添加 `zteplus-plugin` 与 7 选 1 分类 Topic（`zteplus-cat-network` / `zteplus-cat-dns` / `zteplus-cat-security` / `zteplus-cat-monitor` / `zteplus-cat-smarthome` / `zteplus-cat-storage` / `zteplus-cat-tools`）；按需叠加硬件能力 Topic：
   - `zteplus-lite`：提供 `armv5` 或 `any` 并兼容 `ZTEPlus-Lite` 单槽机型；
   - `zteplus-usb`：依赖外接 USB 存储扩展（如带 USB 接口机型）。
2. **正式 Release 与变体命名**（勿勾选 `Draft`/`Pre-release`，同仓多变体保持相同 `manifest.id`）：
   - `<id>-arm64.rpkg`（ARM64 完整版）
   - `<id>-arm64-slim.rpkg`（ARM64 精简版）
   - `<id>-arm64-shared.rpkg` / `<id>-any-shared.rpkg`（Multi-call 薄壳版，约 `6 KiB`，宿主已装 `zteplus-box` 或含匹配 `builtin_applets` 时自动优选）
   - `<id>-armv5.rpkg`（Lite ARMv5 单槽版）
   - `<id>-any.rpkg`（纯脚本或静态页，`arch: "any"`）
   - 签名发布附带 **1 个** `.pub` 公钥（≤ `256 B`）及建议附带 `SHA256SUMS.txt`；**切勿提交 `.key` 私钥**。升级时严格递增 `revision`。

---

## 10. 交付自检清单

- [ ] `manifest.json` 的 `id`、`arch`、`kind`、`entry`、`entry_mode`、`min_host_version`、`memory_mb` 与目标二进制一致（`kind: "page"` 无 `entry`/`port`/`auto_port`/`unix_socket`）；
- [ ] `rpkg lint`、`rpkg verify` 与 `tools/verify_rpkg.py` 全部通过；
- [ ] 若为社区免编译轻量插件，已优先选用官方统一底座（`arch: "any"` + `requires_pkg` 指向 `zteplus-box >= 2.6.0` 或 `2.5.0`），`bin/run.sh` 兼容探测 `$RPKG_DEP_BIN` / `$RPKG_SHARED_BOX`（`--has lua` 或 `--has proxy`），大文件上传下载使用 Go 层 `uploads`/`file_*` 而非 Lua 字符串缓冲，实时推送优先用 `serve_admin.sse`，按需开启 `websocket = true`，使用 `zte.fs.*_usb`/`*_runtime` 前先判 `usb_available()`/`runtime_available()`，未依赖被沙箱禁用的 `io`/`os.execute`/`debug`/`package`；
- [ ] 若支持 Multi-call 复用，逻辑已拆分至 `applet/`（`func Main()` + 局部 `FlagSet`），`bin/run.sh` 正确按 `RPKG_DEP_BIN` → `RPKG_SHARED_BOX` → `RPKG_BUILTIN_BOX --applet` → 回退解析；
- [ ] 若声明 `web_ui.device_action`，`label ≤ 32` 且 `path` 为 `/` 或 `#` 开头相对路径（设备参数放 `#` 片段），未向宿主页面注入脚本或修改宿主 DOM；
- [ ] 进程响应 `SIGTERM` 干净退出（必要时声明 `stop` / `reload`）；日志走 stdout/stderr，可再生缓存放 `${RPKG_RUNTIME_DIR}`，持久化放 `${RPKG_DATA_DIR}`；
- [ ] 如使用 `host_api`，仅申请最小 `host_api` scopes（`plugins:read`、`traffic:read`、`dns:read`、`system:read` 均严格只读且兼容旧宿主 `403`/`404`；勿假设 `dns:read` 会提供 `top_queried`/`top_failing` 浏览历史）；`notify` 仅在真实状态跃迁时触发（≤ `4 KiB` 纯文本无附件）、禁代理短超时不持锁；`summary:write` 不上报密钥；
- [ ] 使用 `$RPKG_USB_DATA_DIR` 前先判空并优雅降级，不在未绑定或低空间时把归档/大文件回写到内置 `/Plugin`；
- [ ] 凡有外部域名请求的插件均已配备冷启动 `127.0.0.1:$RPKG_DNS_PORT`（默认 `1054`）限时回退；订阅 `events:sub` 时兼容 `wan_changed` 的 `payload` 嵌套与扁平格式；
- [ ] 如需第三方账号登录态，已按第 5 节选用服务端 `${RPKG_DATA_DIR}`/`secret: true`、带前缀 `Authorization: Bearer` 或 `direct_ui_url` 直连方案，未假设反代会透传 `Cookie`/`Set-Cookie`；
- [ ] 所有前端 JS 外置满足 `script-src 'self'` CSP，且已用 `rpkg dev -dir <dir>` 在亮/暗主题下完成零路由器自测；
- [ ] 全部敏感字段标记 `secret: true`（且升级未降级为 `text`）；USB 存储类插件未向内置 `/Plugin` 写大文件，并妥善处理 `noexec` 与 `waiting_usb`/`usb_detached`；
- [ ] 如上架 GitHub 社区市场，已使用独立公开仓库、填好 `Description`、打齐 Topics、发布非 Draft/Pre-release 正式 Release、递增 `revision` 且未提交 `.key` 私钥。
