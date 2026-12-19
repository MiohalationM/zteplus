# ZTEPlus HTTP API 契约（`v1.0.0` 后端 · `API v1`）

> **文档状态**：持续维护中。本文件是 [`web/`](../web/README.md) 前端与后端之间**唯一的接口契约**。
> 后端实现：`src/zteplus/internal/server/`（路由与处理器）、`internal/model/`（响应结构体，JSON tag 即契约）。
> 后端版本：`1.0.0`；API 版本：`v1`；固件基线：`V1.0.0.4B8.8000+`。
>
> **约定**：本文件中的每个字段都与 Go 结构体的 JSON tag 一一对应。**改字段名必须先改本文件**，否则视为破坏契约。
> 所有示例中的 MAC 均为文档保留地址（`02:..`，本地管理位），IP 使用 `192.168.5.0/24` 与文档网段，不含任何真实设备数据。

---

## 0. 快速开始（前端开发者）

```bash
# 1. 本地起一个完整的模拟路由器（无需真机、无需 root、Windows 可直接跑）
cd src/zteplus
go run . --dev-mock --listen 127.0.0.1:9099
```

* `--dev-mock` 初始密码：**`zteplus-dev-mock`**（仅本地模拟，发布二进制中不存在该常量之外的任何默认口令）。
* 前端产物放在 **`src/zteplus/web/dist/`**，通过 `//go:embed all:dist` 编译进单二进制。
* 开发时在仓库根目录的 `web/` 中运行 `npm ci` 和 `npm run dev`。Vite 将 `/api/` 和 `/panel/` 请求转发至本地模拟服务。`npm run build` 会重新生成整个 `dist/`，随后需重新编译 Go 程序才能嵌入新界面。
* 目标体积：**gzip 后整包 ≤ 250 KiB**（`--dev-mock` 下用 `du -b` 与 `gzip -9` 自查）。

### 0.1 前端构建契约

| 项 | 要求 |
|---|---|
| 输出目录 | `src/zteplus/web/dist/`（唯一入口，构建脚本请勿写到别处） |
| 入口 | `dist/index.html`（必须存在；缺失时后端返回 404） |
| 静态资源 | `dist/assets/*`（带 hash 文件名，可长期缓存） |
| SPA 路由 | 前端使用 history 模式；后端对未知非 `/api/*`、非 `/panel/*` 路径回退到 `index.html` |
| 离线 | **禁止任何外部 CDN / 远程字体 / 远程图标**；所有资源必须打包 |
| 压缩 | 建议构建期产出 `.gz` 可选；后端不依赖它（`/panel/` 才依赖预压缩） |
| 体积预算 | gzip 后 ≤ 250 KiB；单文件 > 100 KiB 需说明理由 |
| 移动优先 | 目标视口 375×667 起；`viewport-fit=cover`，适配 iOS 安全区 |
| 语言 | 简体中文为默认；文案集中在单一 i18n 文件，便于后续扩展 |

### 0.2 `/panel/`（zashboard）契约

`/panel/` 由后端直接托管**预压缩**的 zashboard 静态资源，路径由 `--panel-dir` 指定；本地开发时可用环境变量 `ZTEPLUS_PANEL_DIR` 指向一个解压目录。前端只需给出入口链接：

```html
<a href="/panel/" target="_blank" rel="noopener">打开 zashboard 面板</a>
```

* 若 `--panel-dir` 为空，`GET /panel/*` 返回 `404 {"error":"panel_disabled"}`。前端应据此隐藏入口或显示「未安装面板」。
* 后端优先返回 `<file>.gz` 并设置 `Content-Encoding: gzip`（请求头含 `Accept-Encoding: gzip` 时），否则回退到原始文件，再回退到 `index.html`（SPA 路由）。
* `/panel/` 的资源**不需要** session cookie（与 zashboard 自身的登录/无鉴权模型一致），但 `/api/core/*` 反代**必须**登录。

---

## 1. 鉴权（Auth）

### 1.1 模型总览

| 要素 | 规则 |
|---|---|
| 口令存储 | `PBKDF2-HMAC-SHA256`，`210000` 次迭代，16 字节随机盐，32 字节派生密钥；格式 `pbkdf2-sha256$<iter>$<salt_b64>$<hash_b64>`（`RawStdEncoding`） |
| 口令最小长度 | 8 字符 |
| 会话 | 默认浏览器会话（不透明随机 32B token，仅存于内存）；亦支持 `remember` = `7d` / `30d` / `persistent`（365 天滑动），使用片上 `SessionSecret` + `SessionEpoch` 的 HMAC-SHA256 签名 Cookie（`v2.` 前缀），重启后仍有效且每次登录零闪存写入 |
| 会话 Cookie | `zteplus_session`，`HttpOnly`，`SameSite=Strict`，`Path=/`；HTTPS 下自动加 `Secure` |
| 会话有效期 | 默认 `session` 12 小时滑动续期；长效会话按模式每小时最多重签一次 |
| CSRF | 每个会话有独立 `csrf_token`；**所有非 GET/HEAD 请求必须带 `X-CSRF-Token` 头** |
| 登录限流 | 每 IP 默认 60 秒内 5 次失败 → 锁定 300 秒；响应 `429` + `Retry-After` |
| Origin 校验 | 变更类请求若带 `Origin`，必须与 `Host` 同源；WebSocket 反代强制校验 `Origin` |
| 暴露面 | 仅监听 LAN（默认 `0.0.0.0:9099`，生产由 `ZTEPLUS_SEC_GUARD` 限制为 LAN/loopback）；`/api/v1/ha/*` 与 `/api/v1/mcp` 分别使用独立 Bearer token |

### 1.2 统一错误结构

所有错误响应体：

```json
{ "error": "machine_readable_code", "message": "人类可读说明" }
```

| HTTP | `error` | 含义 |
|---|---|---|
| 400 | `invalid_json` | 请求体不是合法 JSON，或包含未知字段（后端使用 `DisallowUnknownFields`） |
| 400 | `weak_password` / `invalid_remember` / `invalid_mode` / `invalid_device` / `invalid_domain` / `invalid_config` / `invalid_wol` / `invalid_ipv6_rule` / `invalid_sidestore` / `invalid_minutes` / `invalid_range` / `invalid_action` / `invalid_upload` / `invalid_package` / `missing_package` / `invalid_signature` / `invalid_dns` / `invalid_ai_patch` / `ai_update_failed` / `backup_failed` / `feed_failed` / `outlet_failed` / `update_failed` | 字段校验或业务前置条件失败，`message` 含原因 |
| 401 | `unauthorized` | 无会话、会话过期或 Bearer token 无效 |
| 401 | `invalid_credentials` | 口令错误 |
| 403 | `csrf_invalid` | 缺少或错误的 `X-CSRF-Token` |
| 403 | `origin_invalid` | 跨源变更请求 / 跨源 WebSocket / 跨源 MCP |
| 403 | `ai_disabled` | AI / MCP 接口未启用或未配置令牌 |
| 404 | `not_found` / `panel_disabled` / `no_config` | 资源不存在或功能未启用 |
| 405 | `method_not_allowed` | 方法不支持 |
| 409 | `already_initialised` / `setup_required` / `mode_switch_failed` / `config_rejected` / `config_reset_failed` / `install_rejected` / `restart_failed` / `exit_safe_mode_failed` / `start_failed` / `stop_failed` / `enable_failed` / `disable_failed` / `uninstall_failed` / `update_rejected` / `rules_rejected` / `update_failed` / `backup_busy` / `feed_busy` / `sidestore_failed` / `adblock_enable_failed` / `adblock_disable_failed` / `adblock_update_failed` | 状态冲突（含五道插件门禁、自身升级门禁、规则库门禁与并发互斥锁拒绝） |
| 423 | `update_pending_readonly` | **新版本升级待确认只读试用保护**：响应体同时包含 `"error"`、`"code"` 与 `"message"`。在 `update_pending == true` 期间，集中式中间件拒绝所有非白名单变更类 `/api/*` 请求（含 MCP 写工具）；仅放行 `GET`/`HEAD`/`OPTIONS`、`POST /api/v1/auth/{login,logout}`、`POST /api/v1/system/update/{confirm,rollback}` 以及 `/api/v1/mcp` 的只读调用与会话关闭 |
| 429 | `rate_limited` | 登录限流，见 `Retry-After` |
| 502 | `delivery_failed` / `wake_failed` / `core_unreachable` | 下游投递/唤醒/核心 API 失败 |
| 503 | `core_api_disabled` / `stream_unsupported` | 功能未配置 |

> 注意：成功响应**不会**出现 `error` 字段；前端应以 `res.ok` 为准，不要靠字段存在性判断。

### 1.3 `GET /api/v1/auth/state` — 启动探针（无需登录）

前端**第一个**请求，用于决定显示「初始化」还是「登录」还是直接进主界面。

```json
{
  "setup_required": false,
  "authenticated": true,
  "csrf_token": "Vq3...",
  "remember": "session",
  "persistent": false,
  "version": "1.0.0",
  "model": "V1.0.0.4B8.8000"
}
```

* `setup_required=true`：尚未设置口令（首次开机）。
* `authenticated=true` 且返回 `csrf_token`：已有有效会话，可直接进入主界面并保存 `csrf_token`。

### 1.4 `POST /api/v1/auth/setup` — 首次设置口令

```json
{ "password": "至少8个字符", "remember": "session" }
```

`remember` 可选：`session`（默认，浏览器会话 12h）| `7d` | `30d` | `persistent`（365 天滑动）。

* 成功：`201 Created`

```json
{
  "authenticated": true,
  "csrf_token": "Vq3...",
  "username": "admin",
  "remember": "session",
  "persistent": false,
  "expires_at": "2026-12-14T02:00:00Z",
  "version": "1.0.0"
}
```

* 同时 `Set-Cookie: zteplus_session=...; HttpOnly; SameSite=Strict; Path=/`。
* 已初始化：`409 {"error":"already_initialised"}`。
* 口令过短：`400 {"error":"weak_password"}`。

### 1.5 `POST /api/v1/auth/login`

```json
{ "password": "...", "remember": "7d" }
```

* 成功：`200`，响应体同 §1.4，并下发 Cookie。
* 口令错误：`401 {"error":"invalid_credentials"}`。
* 未初始化：`409 {"error":"setup_required"}`。
* 限流：`429 {"error":"rate_limited"}` + `Retry-After: <秒>`。

### 1.6 `GET /api/v1/auth/session` — 会话详情（需登录）

```json
{
  "authenticated": true,
  "csrf_token": "Vq3...",
  "username": "admin",
  "remember": "session",
  "persistent": false,
  "expires_at": "2026-12-14T02:00:00Z",
  "version": "1.0.0"
}
```

前端可用它在校验页面刷新后重新拿到 `csrf_token`。

### 1.7 `POST /api/v1/auth/logout` & `POST /api/v1/auth/logout-all` — 登出（需登录 + CSRF）

* `POST /api/v1/auth/logout`：请求体为空，注销当前会话并清除 `zteplus_session` Cookie；成功 `200 {"ok": true}`。
* `POST /api/v1/auth/logout-all`：请求体为空，递增片上 `session_epoch` 并清空全部内存会话，**立即令所有设备上的长效与临时会话失效**并清除当前 Cookie；成功 `200 {"ok": true}`。

### 1.8 `POST /api/v1/auth/password` — 修改口令（需登录 + CSRF）

```json
{ "current_password": "...", "new_password": "..." }
```

* 成功：`200 {"ok": true}`。**其他所有会话立即失效**，当前会话保留。
* 当前口令错误：`401 {"error":"invalid_credentials"}`。
* 新口令过短：`400 {"error":"weak_password"}`。

---

## 2. 状态与实时遥测

### 2.1 `GET /api/v1/status` — 轮询兜底（需登录）

SSE 不可用时的降级方案；**建议 5 秒轮询**。完整结构：

```json
{
  "time": "2026-12-13T12:00:00Z",
  "version": "1.0.0",
  "build": "1.0.0+release",
  "uptime_seconds": 7320,
  "mode": "hybrid",
  "preferred_mode": "hybrid",
  "explicit_port": 7890,
  "safe_mode": false,
  "update_pending": false,
  "core": {
    "driver": "meow-rs",
    "running": true,
    "state": "running",
    "version": "v0.31.1",
    "meta": true,
    "tun_stack": "system",
    "config_sha256": "a1b2c3d4...",
    "lkg_available": true,
    "lkg_updated_at": "2026-12-13T10:00:00Z",
    "last_error": "",
    "rss_bytes": 13193216,
    "pid": 1901
  },
  "recovery": {
    "state": "running",
    "crashes_in_120s": 0,
    "last_crash": "0001-01-01T00:00:00Z",
    "safe_mode": false,
    "safe_mode_since": "0001-01-01T00:00:00Z",
    "bypass_since": "0001-01-01T00:00:00Z",
    "last_action": "started and attached"
  },
  "wan": {
    "iface": "ppp0",
    "rx_bps": 18234567,
    "tx_bps": 2345678,
    "rx_bytes_total": 812345678901,
    "tx_bytes_total": 91234567890,
    "daily_rx_bytes": 18446744073,
    "daily_tx_bytes": 3221225472,
    "upload_download_ratio": 0.17,
    "pcdn_alert": false,
    "pcdn_window_minutes": 60,
    "pcdn_ratio_threshold": 0.8,
    "pcdn_min_upload_mib": 512,
    "conntrack_entries": 428,
    "updated_at": "2026-12-13T12:00:00Z"
  },
  "adblock": {
    "smart_running": true,
    "real_running": true,
    "capture_active": true,
    "enabled": true,
    "paused": false,
    "paused_until": null,
    "pause_remaining_seconds": 0,
    "block_mode": "nxdomain",
    "anti_dot": false,
    "quic_reject": true,
    "blocked_today": 1284,
    "allowed_today": 15320,
    "errors_today": 0,
    "recovered_today": 2,
    "blocklist_domains": 230412,
    "whitelist_domains": 2,
    "blacklist_domains": 0,
    "lists": ["awavenue", "anti_ad", "adguard_dns"]
  },
  "devices": { "total": 6, "online": 6, "unknown": 0 },
  "plugins": {
    "installed": 3,
    "running": 2,
    "memory_cap_mb": 32,
    "memory_used_mb": 16,
    "flash_free_bytes": 22564480,
    "flash_floor_bytes": 2621440
  },
  "storage": {
    "plugin_free_bytes": 22564480,
    "plugin_floor_bytes": 2621440,
    "plugin_installable_bytes": 19943040,
    "plugin_total_bytes": 31457280,
    "plugin_installed_bytes": 4850000,
    "runtime_free_bytes": 67108864
  },
  "stewards": [
    { "id": "sec-guard", "name": "安全护盾", "enabled": true, "state": "active", "summary": "8085/8086 仅 LAN 可达" }
  ],
  "alerts": [
    { "id": "a1", "level": "info", "code": "boot", "message": "控制面启动完成", "time": "2026-12-13T10:00:00Z" }
  ],
  "onboarding": {
    "needed": false,
    "completed": true,
    "has_subscription": true,
    "smart_routing": true,
    "has_adblock": true
  },
  "clock": {
    "time": "2026-12-15T11:50:00Z",
    "build_epoch": "2026-12-13T00:00:00Z",
    "clamped": false,
    "sntp_ok": true,
    "suspect": false,
    "error": ""
  },
  "ipv4_transparent_proxy": true,
  "dns_capture_active": true,
  "ipv6_stock_direct": true,
  "model": "BE5100 / ZXSLC SR7100",
  "kernel": "5.4.196"
}
```

`clock`（可选）是前向时钟守卫的只读视图：`suspect == true` 表示系统时间早于构建时间（典型是冷启动停留在 1970），此时 TLS 与加密 DNS 会失效，前端应展示告警并提供「立即同步时钟」。

**前端口径要求**（架构设计 §4.2.1 / §4.2.2）：界面必须区分「原厂硬件直连」「核心直连」「代理出口」，并始终标注**「仅 IPv4 透明代理」**（`ipv4_transparent_proxy=true` + `ipv6_stock_direct=true` 时显示「IPv6 保持原厂直连」）。

零值时间 `0001-01-01T00:00:00Z` 表示「从未发生」，前端应渲染为 `—` 而不是「0001 年」。

### 2.2 `GET /api/v1/telemetry/stream` — SSE（需登录）

`Content-Type: text/event-stream`，**每 2 秒**一帧，另有每 20 秒一次的保活 ping。

```text
: zteplus telemetry

event: sample
data: {"time":"2026-12-13T12:00:02Z","rx_bps":18234567,"tx_bps":2345678,"rx_bytes_total":812345678901,"tx_bytes_total":91234567890,"mem_total_bytes":432799744,"mem_available_bytes":261095424,"cpu_percent":11.4,"conntrack_entries":428}

event: ping
data: {}
```

* 事件名固定为 `sample`（数据帧）与 `ping`（保活）。
* 前端用 `new EventSource("/api/v1/telemetry/stream")`；**SSE 连接会自动带 Cookie**。
* 断线时浏览器自动重连；同时保留 §2.1 的 5 秒轮询作为兜底。
* 每个订阅者有 8 帧缓冲；后端在拥塞时**丢弃**而不是阻塞采样器（前端应容忍缺帧）。

### 2.3 `GET /api/v1/telemetry/history?range=24h` — 24 小时曲线

`range` ∈ `1h` | `6h` | `24h` | `all`（默认 `24h`）；非法值 `400 {"error":"invalid_range"}`。

```json
{
  "range": "24h",
  "bucket_seconds": 60,
  "points": [
    { "time": "2026-12-12T12:01:00Z", "rx_bytes": 187654321, "tx_bytes": 31876543, "sampled_seconds": 60 }
  ]
}
```

* 固定 **1 分钟**一个桶，最多 1440 点；桶内为字节数（非速率）。
* 平均速率用 `rx_bytes * 8 / sampled_seconds` 计算。旧数据缺少有效采样时长时回退到 `bucket_seconds`。

### 2.4 `GET /api/v1/telemetry/live?limit=60` — 最近实时采样

`limit` ∈ `1..120`（默认 60）。

```json
{ "samples": [ { "time": "...", "rx_bps": 0, "tx_bps": 0, "rx_bytes_total": 0, "tx_bytes_total": 0, "mem_total_bytes": 0, "mem_available_bytes": 0, "cpu_percent": 0, "conntrack_entries": 0 } ] }
```

---

## 3. 设备（`device-policy`）

### 3.1 `GET /api/v1/devices`

接口立即返回最近一次设备快照。后台每 20 秒发现设备并更新速率。打开设备页或通过 Home Assistant 读取状态时会触发额外采样，多个客户端共用采样结果，建议每 6 秒读取一次。设备采集与每 2 秒的 WAN 流量采样独立运行。

```json
{
  "devices": [
    {
      "mac": "02:11:22:33:44:04",
      "ip": "192.168.5.14",
      "hostname": "PS5-01",
      "alias": "游戏机 (UU)",
      "role": "direct_clean",
      "adblock_bypass": false,
      "known": true,
      "online": true,
      "last_seen": "2026-12-13T11:57:00Z",
      "vendor": "Sony",
      "interface": "eth1",
      "uu_coexist": true,
      "conn_count": 62,
      "rx_bps_est": 4123456,
      "tx_bps_est": 512345,
      "rx_bytes_est": 0,
      "tx_bytes_est": 0
    }
  ]
}
```

**角色语义（必须原样呈现）**：

| `role` | 中文名 | DNS | 流量路径 |
|---|---|---|---|
| `smart` | 智能分流 + 去广告 | 过滤入口 `:1055` → 核心 `:1053`（Fake-IP） | `ZTEPLUS_TCP_REDIR` → `:7892` |
| `adblock_only` | 仅去广告 · 真实 IP 直连 | **独立 `:1054`，绝不发 Fake-IP** | 跳过代理链，走原厂 FFE/NPU |
| `direct_clean` | 纯净直连 · UU 共存 | 原厂 dnsmasq | 跳过代理和 DNS 过滤，适合原厂加速 |
| `global` | 核心接管（兼容） | 过滤入口 `:1055` → 核心 `:1053` | 与 `smart` 共用核心规则 |

`smart` 和 `global` 在设备跳过过滤、过滤关闭或过滤入口不可用时直接使用 `:1053`，保留 Fake-IP 映射。`adblock_only` 跳过过滤时使用原厂 DNS。`global` 是旧版角色名，无法单独强制一台设备全局走节点。

`known` 保留用于旧客户端兼容，设备统计 `unknown` 固定为 0。新设备接入时仅更新设备列表。

新装 meow-rs 默认启用「智能分流」。预设海外服务和自定义代理域名走 `PROXY`，自定义规则按域名后缀从长到短匹配；随安装器按固定提交下载并校验的 `china-ip.mrs` 规则集让中国大陆地址直连，其余目标走 `PROXY`。缺少规则集时，为兼容旧安装继续使用预设域名规则和 `MATCH,DIRECT`，接口通过 `china_ip_rules_ready` 明示规则集状态。旧配置缺少 `proxy.daily` 时沿用 `MATCH,PROXY`。配置 GeoIP 库时保留 `GEOIP,CN,DIRECT` 兼容行为。`DIRECT` 和选择了 `DIRECT` 的 `PROXY` 均由核心直连。原厂硬件直连对应 `direct_clean` 和 `adblock_only`。

`rate_source` 为 `wifi` 或 `port` 时，`rx_bps` / `tx_bps` 分别为终端下载和上传速率，单位 bit/s，含局域网流量。`wifi` 使用无线站点计数，`port` 使用仅发现一台在线终端的有线端口计数。`link_mbps` 和 `signal_dbm` 按驱动可用性返回。在线终端缺少有效计数差值时使用 `rx_bps_est` / `tx_bps_est`，按 conntrack 连接数占比估算并标注 `≈`。离线终端显示 `—`，`internal` 为真的内部设备从终端列表和汇总中排除。

### 3.2 `PATCH /api/v1/devices/{mac}`（需 CSRF）

`{mac}` 支持 `aa:bb:cc:dd:ee:ff`、`AA-BB-...`、`aabbccddeeff`，后端统一归一化为小写冒号形式。

请求体（**所有字段可选，只传要改的**）：

```json
{
  "alias": "客厅电视",
  "role": "adblock_only",
  "route": "",
  "adblock_bypass": false,
  "smart_home": true,
  "internet_paused": false,
  "pause_minutes": 0,
  "known": true,
  "uu_coexist": false
}
```

* 成功：`200`，返回更新后的**单个** `Device` 对象（结构同 §3.1 的数组元素）。
* 未知字段 → `400 invalid_json`；非法 `role` / 非法 MAC → `400 invalid_device`。
* 若当前为 `hybrid`/`tun_only` 或独立 DNS 接管态，后端会**立即重算 iptables 规则**（`-m mac` 精确匹配，无 `ipset`）。
* 「一键设为游戏机（UU 共存）」= `{"role":"direct_clean","uu_coexist":true}`。
* `route` 可为设备绑定独立出口（具体节点/地区/代理链槽位），空串表示跟随全局策略。
* `smart_home` 用于标记和筛选设备。`internet_paused` 独立于代理模式，按 MAC 限制 IPv4/IPv6 外网转发和本机代理入口，保留局域网通信（可选 `pause_minutes` 定时恢复，禁止暂停发起请求的当前设备 IP）。已建立的连接可能延迟断开。

### 3.3 `PATCH /api/v1/devices` — 批量标记设备（需 CSRF）

```json
{
  "macs": ["02:11:22:33:44:04", "02:11:22:33:44:05"],
  "smart_home": true,
  "known": true
}
```

* `macs` 必填，1..512 项；`smart_home` 与 `known` 至少提供一项。成功返回 `200 {"ok": true}`；参数无效返回 `400 invalid_device`。

---

## 4. 代理与核心

### 4.1 `GET /api/v1/proxy`

```json
{
  "mode": "hybrid",
  "preferred_mode": "hybrid",
  "core": { "...": "见 §2.1 core" },
  "recovery": { "...": "见 §2.1 recovery" },
  "explicit_port": 7890,
  "ipv4_transparent_proxy": true,
  "dns_capture_active": true,
  "ipv6_stock_direct": true
}
```

### 4.2 `POST /api/v1/proxy/mode`（需 CSRF）

```json
{ "mode": "hybrid" }
```

`mode` ∈ `bypass` | `explicit` | `hybrid` | `tun_only`。

成功：`200`

```json
{
  "mode": "hybrid",
  "preferred_mode": "hybrid",
  "dns_capture_active": true,
  "core": { "...": "" },
  "recovery": { "...": "" }
}
```

模式语义（**UI 文案必须一致**）：

| `mode` | 行为 | 备注 |
|---|---|---|
| `bypass` | 清空代理流量接管链（`ZTEPLUS_TCP_REDIR` / `ZTEPLUS_UDP_MARK` / `pref 100` / `table 1000`），恢复 `ip_forward=0`（仅当本程序改过） | **永远保留 `ZTEPLUS_SEC_GUARD`；独立 DNS/去广告/内网 Hosts 仍可生效（见下文）** |
| `explicit` | 不装代理转发接管链，仅核心监听 LAN `:7890` 混合端口 | 最保守；**独立 DNS/去广告/内网 Hosts 仍可生效** |
| `hybrid` | **保持原厂 `ip_forward=0`**，按设备角色重定向 DNS（见 3.1）+ TCP `REDIRECT :7892` + QUIC `UDP/443 REJECT` + Fake-IP 泄漏兜底 | 默认主力 |
| `tun_only` | 显式设 `ip_forward=1`，UDP 经 `fwmark 0x00100000` → `pref 100` → `table 1000` → `tun0`；退出立即恢复 `0` | 进阶/实验档 |

**独立解耦的 DNS / 去广告 / 内网 Hosts（`bypass` 与 `explicit` 模式）**：

* 当代理处于 `bypass` 或 `explicit`（且未进入安全模式）时，只要满足以下任一条件——**去广告已启用**（`adblock.enabled`）、**已配置任意 DNS 优选上游**（`len(dns.upstreams) > 0`）、或**存在已启用的内网域名覆写**（`dns.hosts`）——数据面会自动仅挂载 `ZTEPLUS_DNS_REDIR`（将 `br0` 上 TCP/UDP `:53` 重定向至真 IP 引擎 `:1054`，并按需在 `ZTEPLUS_FWD_GUARD` 下发 `anti_dot` 阻断公网 TCP `:853`），响应中的 `dns_capture_active` 为 `true`。
* 独立 DNS 模式下**绝不发 Fake-IP**，也绝不接管 TCP/UDP 转发流量；设为 `direct_clean` 的设备（以及开启去广告过滤时勾选 `adblock_bypass` 的设备）跳过重定向，直接走原厂 dnsmasq。三项本地 DNS 能力均未启用时，`ZTEPLUS_DNS_REDIR` 彻底拆除（`dns_capture_active=false`）。
* `preferred_mode` 记录最近一次开启代理时的非 `bypass` 模式（默认 `hybrid`），便于控制台一键恢复开关代理。

失败：`409 {"error":"mode_switch_failed","message":"..."}`（例如安全模式中只允许 `bypass`）。

### 4.3 `GET /api/v1/proxy/core`

返回 §2.1 的 `core` 对象。

### 4.4 `POST /api/v1/proxy/core/restart`（需 CSRF）

无请求体。走「校验 → 重启 → **90 秒健康确认** → 晋升 LKG」流程；失败自动回滚 LKG。成功返回最新 `core` 对象；失败 `409 restart_failed`。

### 4.5 `GET /api/v1/proxy/core/config`

```json
{ "yaml": "mixed-port: 7890\nredir-port: 7892\n...", "core": { "...": "" } }
```

无可用配置时 `404 {"error":"no_config"}`。

### 4.6 `PUT /api/v1/proxy/core/config`（需 CSRF）

```json
{ "yaml": "mixed-port: 7890\n..." }
```

* 后端先执行 `<core> -t -f <tmp>` 校验，再原子落盘、重启、90 秒探针；**只有通过才晋升 `lkg.json`**，否则自动回滚。
* 成功：`200` + 最新 `core` 对象。
* 校验失败 / 回滚：`409 {"error":"config_rejected","message":"supervisor: rolled back to last known good: ..."}`。
* `bypass` / `explicit` 模式下不允许手改（由 `CoreDriver` 自动生成）：`409`。
* **注意**：`dns.nameserver` 只接受原厂 dnsmasq（`127.0.0.1:53` 等回环/私网地址）、合规公网明文 UDP `:53` 或已核验的 `https://` DoH / `tls://` DoT。
* **`POST /api/v1/proxy/config/reset`**（别名 **`POST /api/v1/proxy/core/config/reset`**，需 CSRF）：无请求体；从自定义核心 YAML 恢复为 ZTEPlus 内置托管配置并原地热重载（`bypass` 或安全模式下返回 `409 config_reset_failed`）。

---

### 4.7 `GET / POST /api/v1/feeds/{kind}`

节点来源包括 `proxy`、`proxy2`、`proxy3` 和单节点 `fallback`（4 槽）；广告过滤列表扩展至 **16 个槽位**（`adblock`、`adblock2`..`adblock16`）。`GET /api/v1/feeds/proxy` 或 `GET /api/v1/feeds/adblock` 返回的 `sources` 包含同类的全部槽位；每个来源返回 `count`、`exceptions`、`skipped`、`hours`、`bytes` 与可选的 `disabled`、`online`、`preset`、`quota`、`updated`、`next_refresh`、`error`（`next_refresh` 为预计下次自动刷新或重试的 UTC 时间）。`POST` 需要登录与 CSRF，并发执行返回 `409 feed_busy`。

**去广告引擎规格与响应扩展（`GET /api/v1/feeds/adblock`）**：

* **80 万级零指针压缩引擎**：`dnsguard` 采用反向标签前端编码（front-coded）零指针紧凑数据结构，支持合并去重后最高 **`800,000` 条域名规则**（800k 满载常驻堆约 `9.1 MiB`，约 `12.2 B/域名`，零 GC 指针，零中断原子重载）；单列表下载/上传上限 **`8 MiB`**，`/Plugin` 压缩闪存总预算 **`8 MiB`**（每槽独立 gzip 落盘，不常驻原始文本）。
* **`presets`（17 套实测内置预设）**：每项包含 `id`、`name`、`description`、`url`、`hours`、`recommended`、`homepage`、`category`（`cn` | `global` | `privacy` | `device`）、`rule_hint`、`size_hint_kb`、`tags` 与可选 `warning`（覆盖 `awavenue`、`anti_ad`、`adguard_dns`、`oisd_small`、`oisd_big`、`hagezi_normal`、`hagezi_pro`、`hagezi_tif_mini`、`adrules_dns`、`adblockdnslite`、`easylistchina`、`easyprivacy`、`peterlowe`、`hagezi_xiaomi`、`hagezi_huawei`、`hagezi_winoffice`、`hagezi_apple`）。
* **`meta`（`AdFeedMeta`）**：包含全局自动刷新计划（`auto_refresh`、`refresh_hours`、`next_refresh`）、上限与用量（`max_lists: 16`、`max_rules: 800000`、`max_list_bytes: 8388608`、`merged_rules`/`merged_block`/`merged_allow`、`flash_used_bytes`/`flash_budget_bytes`、`plugin_free_bytes`/`plugin_floor_bytes`、`busy`/`progress`）以及 **3 套一键组合包 `bundles`**：`minimal`（极简零误杀）、`balanced`（均衡推荐主力，推荐）、`strong`（强效高拦截 + 防钓鱼）。

**`POST /api/v1/feeds/{kind}` 支持的 `action`**：

| `action` | 适用 | 说明 |
|---|---|---|
| `preview` | 代理 / 广告 | 接受 UTF-8 `text` 或公网 HTTPS 直链 `url` + `hours`（`1..168`，443 端口，禁止重定向）。代理上限 2 MiB / 512 节点；广告单列表上限 8 MiB，支持 `\|\|ads.example^`、`@@\|\|ok.ads.example^`、纯域名与 hosts 精确匹配，返回 5 分钟有效 `preview` 令牌及增删差异（`added`/`removed`/`merged`）。 |
| `apply` | 代理 / 广告 | 携带 `preview` 令牌，原子替换当前槽位并保存。 |
| `install` | 仅广告 | 一键下载、校验并生效单个内置预设（`preset`）或公网 HTTPS `url`，无需两步预览。 |
| `install_batch` | 仅广告 | 携带 `presets: ["awavenue","anti_ad",...]`（对应组合包或多选预设），原子批量安装并合并生效。 |
| `refresh` / `refresh_all` | 代理 / 广告 | `refresh` 刷新单个在线槽位；`refresh_all`（仅广告）批量刷新所有启用的在线过滤列表。自动刷新失败后约 15 分钟重试。 |
| `settings` / `interval` | 代理 / 广告 | 代理源免重填直链修改刷新间隔 `hours`（`1..168`）；广告源更新**全局**自动刷新计划（`auto_refresh: bool`、`hours: 1..168`）。 |
| `undo` | 仅广告 | 撤销最近一次广告列表变更并恢复上一快照。 |
| `lookup` | 仅 `adblock` | 携带 `domain` 查询域名命中判定（`decision`/`reason`/`matches`）。 |
| `enable` / `disable` / `remove` | 代理 / 广告 | 启用、暂停或清空当前槽位；移除广告列表时保留手动黑白名单。 |

### 4.8 `GET / POST /api/v1/proxy/outlet`

GET 返回当前方案及探测状态。POST 需要登录和 CSRF，成功时返回相同结构。

```json
{
  "custom": false, "daily": true, "automatic": true,
  "china_ip_rules_ready": true,
  "delay_ms": 980, "checked": 1797177509, "failures": 0, "switches": 0,
  "domains": ["google.com", "github.com"],
  "sites": {"proxy": "", "direct": "", "scenes": {"apple": "proxy"}},
  "scene_rules": [
    {
      "id": "apple",
      "label": "Apple 全部走代理",
      "mode": "proxy",
      "target": "PROXY",
      "domains": ["apple.com", "icloud.com"]
    }
  ]
}
```

| POST 请求体 | 行为 |
|---|---|
| `{"action":"daily"}` | 在运行中的 `hybrid` 启用智能分流。要求 meow-rs、无 GeoIP 库且默认角色非 `global`。活动配置与系统生成的配置不一致时拒绝覆盖。 |
| `{"action":"sites","previous":{"proxy":"","direct":""},"sites":{"proxy":"example.org","direct":"shop.example.org"}}` | 在运行中的 `hybrid` 中同时更新策略和网站例外。`previous` 必须匹配最近读取的 `sites`。 |
| `{"action":"auto"}` | 按地区偏好、来源和近期质量选择节点，并开启自动切换。整批失败时保留当前出口。 |
| `{"action":"select","name":"DIRECT"}` | 固定 `PROXY` 出口并关闭自动切换。`name` 可换成该组内的节点原名。 |
| `{"action":"diagnose","name":"example.org","resolve":true}` | 返回 `filter` 和最多 50 条匹配的 `connections`。域名查询可带 `resolve` 获取路由器解析的 `dns_answers`（最多 8 个 IPv4 地址）或 `dns_error`。已拦截的域名和设备 IPv4 查询跳过解析。 |

`local_domains` 为局域网直连后缀。`device_routes` 以设备已绑定的目标为键，值为当前实际选择的出口，`REJECT` 表示暂停，空字符串表示暂时无法读取。代理节点在出口侧解析到的地址可能与路由器的结果不同。

`china_ip_rules_loaded` 是智能分流下从运行核心读取的大陆地址规则数。`china_ip_rules_ready` 仅表示本地 MRS 规则文件存在且非空。离线安装可传 `--skip-china-ip-rules`，此时智能分流保留历史的未命中直连兜底。安装器默认下载固定提交的规则文件并校验 SHA-256，也可用 `--china-ip-rules PATH` 提供同一固定版本的本地文件。

`domains` 为生成智能分流规则所用的域名后缀（示例仅列两项）。`sites.routing` 省略时使用智能分流，`global` 代理接管的外网连接，`selective` 只代理明确指定的网站。三种策略均优先应用网站例外。`sites.proxy`、`sites.direct` 和 `sites.routes` 的四个双跳槽位均使用换行分隔的域名，合计最多 64 项及 4096 字节。拒绝重复域名、IP、URL 和通配表达式。自定义规则先于预设，内部按更具体的子域名优先。保存经过核心验证、重启和健康确认。SSH 诊断输出省略网站清单。

`sites.scenes` 是中间地带服务的确定性策略，仅接受 `""`、`"direct"`、`"proxy"`，其中 `"direct"` 归一化为 `""`（零值），因此旧 `config.json` 缺少该字段时行为不变、重新序列化也不会写入。`apple`、`microsoft` 默认把国内 CDN 与更新地址直连；`steam` 默认商店/社区走代理、游戏下载直连；任一字段设为 `"proxy"` 时该服务全部走代理。字段位于 `sites` 内，因此乐观并发（`previous` 比较）与配置重建自动生效。

`scene_rules` 是当前生效场景规则的只读预览，供控制台诊断直接渲染，避免前端重复维护域名清单。`mode` 为 `default` 或 `proxy`，`target` 为 `DIRECT` 或 `PROXY`，`domains` 为该组域名后缀。

规则瀑布顺序固定为：`RULE-SET,ads,REJECT`（有广告规则时）→ 局域网后缀 `DOMAIN-SUFFIX,{lan,local,localdomain,home.arpa},DIRECT` 与私有 `IP-CIDR,...,DIRECT,no-resolve` → 用户自定义例外（`sites.direct` / `sites.proxy` / `sites.routes`，长后缀优先）→ 智能分流下的 `scene_rules` → 内部海外直通域名（不对外宣称硬编码清单）→ 解析私有 `IP-CIDR,...,DIRECT` → `RULE-SET,china-ip,DIRECT` → `MATCH,PROXY`（仅 `selective` 或缺少 `china-ip.mrs` 时为 `MATCH,DIRECT`）。`global` 模式仍先直连局域网与私有网段，再应用用户例外，最后 `MATCH,PROXY`。

`custom` 标识自定义核心配置，`daily` 和 `automatic` 表示当前生效的策略。`checked` 是最近一次自动探测的 Unix 秒数，`0` 表示尚无记录。`delay_ms` 是经节点访问 HTTPS 204 目标的耗时，`0` 表示无有效结果。`failures` 为连续失败次数，`switches` 只计后台切换。重载订阅、手动固定或恢复核心时重置这些运行期统计。失败返回 `400 outlet_failed`。

自动模式每分钟检测当前节点，首次失败后约 15 秒换目标复测，连续两次失败才尝试切换。候选按地区和来源分批检测，并发上限 3。同级首批优先复测一名近期稳定的候选。分数接近且双方都有 30 分钟内的手动测速结果时，优先考虑快至少 25% 的节点。后台轮询每五分钟最多检测两个其他候选，样本不足时每两分钟补测最多两个。后台切换只更新内存。

### 4.9 节点偏好、测速与双跳代理链

以下端点与 `/api/v1/proxy/outlet` 共用同一响应结构，分别提供语义化路径入口（`POST` 需登录 + CSRF）：

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/v1/proxy/speedtest` | `GET` / `POST` | `GET` 查询当前下载测速状态（`speed: { id, running, current, results: [{ name, bytes, first_ms, total_ms, bps, error }] }`）；`POST` 启动批量测速（`names`、`size`，默认 `action="download"`，双源 Cloudflare / Fastly 自动回退）或传 `{"action":"cancel"}` 中止。 |
| `/api/v1/proxy/chains` | `GET` / `POST` | 管理最多 4 条双跳代理链槽位（`ZTEPLUS-R1`..`ZTEPLUS-R4`）。`GET` 返回 `chains` 与运行态 `routes`；`POST` 保存槽位配置（`slot`、`chain`、`previous_chain` 乐观并发）或传 `{"action":"test-chain","chain":{...}}` 实测延迟。 |
| `/api/v1/proxy/nodes` | `GET` / `POST` | 查询或调整节点元数据偏好与订阅源策略：`POST` 支持单节点地区纠偏/禁用（`name`/`names`、`region`、`disabled`）及订阅源标签/优先级/用途设置（`source`）。 |

## 5. 去广告（`dnsguard` · `:1054` 真实 IP 和 `:1055` 智能过滤）

### 5.1 `GET / PATCH /api/v1/adblock` 及启停开关

* `GET /api/v1/adblock`：返回 §2.1 的 `adblock` 对象（含 `smart_running`、`real_running`、`capture_active`、`errors_today`、`recovered_today`）。UDP 转发遇到超时或 SERVFAIL 时向同一上游重试一次，重试和截断转 TCP 共用三秒期限。
* `PATCH /api/v1/adblock`（需 CSRF）：请求 `{"enabled": true|false}`，运行期切换去广告总开关并即时重算数据面 DNS 接管状态（含 `bypass`/`explicit` 独立解耦路径），返回最新 `adblock` 对象。
* `POST /api/v1/adblock/enable`（需 CSRF）：无请求体，等价于 `enabled=true`，返回最新 `adblock` 对象；失败返回 `409 adblock_enable_failed`。
* `POST /api/v1/adblock/disable`（需 CSRF）：无请求体，等价于 `enabled=false`（停止过滤；若无 DNS 优选上游与内网 Hosts 且代理关闭，同时自动解除 `ZTEPLUS_DNS_REDIR`），返回最新 `adblock` 对象；失败返回 `409 adblock_disable_failed`。

### 5.2 `POST /api/v1/adblock/pause`（需 CSRF）

```json
{ "minutes": 5 }
```

`minutes` ∈ `1..1440`，缺省 `5`。成功：

```json
{
  "paused": true,
  "paused_until": "2026-12-13T12:05:00Z",
  "remaining_seconds": 300,
  "adblock": { "...": "" }
}
```

暂停期间，查询按设备原有解析方式转发，正常应答记为 `paused`。到点自动恢复。

### 5.3 `POST /api/v1/adblock/resume`（需 CSRF）

无请求体。成功：`200 {"paused": false, "adblock": {...}}`。

### 5.4 `GET /api/v1/adblock/logs?limit=100&action=blocked`

`limit` ∈ `1..500`（默认 100）；`action` 可选 `blocked` | `allowed` | `whitelisted` | `blacklisted` | `paused` | `error`。

```json
{
  "entries": [
    {
      "time": "2026-12-13T11:59:13Z",
      "domain": "ads.tracking.example",
      "qtype": 1,
      "client": "192.168.5.13",
      "action": "blocked",
      "rcode": 3,
      "reason": "list match"
    }
  ]
}
```

* 内存环形缓冲（默认 500 条），**零闪存写入**。
* `rcode` 的常见值有 `0`（正常）、`2`（解析失败）、`3`（域名不存在）、`5`（拒绝）。以 `action` 区分主动拦截和上游应答。最终解析失败记为 `error`，可通过 `action=error` 筛选最近 500 条中的失败记录。
* `elapsed_ms` 表示转发总耗时，少于 1 毫秒时省略。`retried` 标记超时或 SERVFAIL 后的重试。
* 前端「一键加白」直接用 `domain` 调 §5.6。

### 5.5 `DELETE /api/v1/adblock/logs`（需 CSRF）

清空环形缓冲。成功：`200 {"entries": []}`。

### 5.6 `POST /api/v1/adblock/whitelist`（需 CSRF）

```json
{ "domain": "shop.example.com" }
```

支持 `example.com`、`*.example.com`、`||example.com^` 写法，后端归一化。成功返回最新 `adblock` 对象。非法域名 `400 invalid_domain`。

### 5.7 `DELETE /api/v1/adblock/whitelist/{domain}`（需 CSRF）

成功返回最新 `adblock` 对象。

### 5.8 `POST /api/v1/adblock/blacklist`（需 CSRF） / `DELETE /api/v1/adblock/blacklist/{domain}`（需 CSRF）

同 §5.6/§5.7，作用于用户自定义拦截列表（优先级高于内置列表，低于白名单）。

### 5.9 `GET /api/v1/adblock/manual`

登录后返回 `whitelist` 和 `blacklist` 两个手动域名列表。空列表可为 `null`。加入其中一份时同步从另一份移除相同域名。订阅导入的规则仅通过 §4.7 提供统计。

---

## 6. `.cpk` 插件中心

### 6.1 `GET /api/v1/plugins`

```json
{
  "plugins": [
    {
      "id": "vpn-wireguard",
      "name": "WireGuard 远程回家",
      "version": "1.0.2",
      "description": "手机 5G 经家庭公网 IPv6 直连回家",
      "author": "zteplus",
      "license": "MIT",
      "enabled": true,
      "running": true,
      "autostart": true,
      "memory_mb": 12,
      "ports": [ { "port": 51820, "proto": "udp", "purpose": "wireguard" } ],
      "entry": "bin",
      "args": [],
      "binary_sha256": "1a1a...",
      "package_sha256": "2b2b...",
      "signed": true,
      "installed_at": "2026-12-11T12:00:00Z",
      "files": ["bin", "manifest.json", "ui-schema.json"],
      "ui_schema": { "...": "见 §6.7" },
      "config": { "listen_port": 51820 },
      "pid": 2210,
      "last_error": "",
      "last_start": "2026-12-13T11:00:00Z"
    }
  ]
}
```

### 6.2 `POST /api/v1/plugins/{preview,install,{id}/update}`（需 CSRF · `multipart/form-data`）

| 字段 | 类型 | 说明 |
|---|---|---|
| `package` | file | 必须是 `.cpk`（tar.gz），≤ 16 MiB |
| `sha256` | text（可选） | 预期 `.cpk` SHA-256，用于二次防篡改校验（`{id}/update` 必填） |
| `previous` | text（可选） | 已装版本的 `package_sha256` 乐观并发校验（`{id}/update` 必填） |

* `POST /api/v1/plugins/preview`：执行全部五道门禁与版本/Schema 兼容性检查（不落盘、不修改运行态），返回预览后的 `Installed` 对象（升级场景含 `previous_version`、`previous_sha`、`flash_bytes`）。
* `POST /api/v1/plugins/install`：全新安装插件；成功 `201` + 单个 `Installed` 对象。
* `POST /api/v1/plugins/{id}/update`：原地原子升级指定插件（校验版本号递增、禁止已签名插件降级为未签名包、校验新版 `ui-schema` 不丢失原有 `secret` 字段并兼容保留现有配置；通过 `.cpk-change/change.json` 事务目录防掉电半成品）；成功 `201` + 更新后的 `Installed` 对象。

**五道门禁**（任一失败 → `409 {"error":"install_rejected","message":"plugins: gate <name>: ..."}`）：

| 门 | `message` 前缀 | 检查内容 |
|---|---|---|
| `integrity` | `plugins: gate integrity:` | `.cpk` SHA-256、解压上限（payload ≤ 32 MiB）、`binary_sha256` 匹配、可选 Ed25519 签名（发布模式强制） |
| `arch` | `plugins: gate arch:` | `firmware_min` ≤ 当前固件；ELF64 **AArch64** 且 **`PT_INTERP` 数量 = 0**（必须纯静态） |
| `space` | `plugins: gate space:` | 安装后 `/Plugin` 剩余 ≥ `2621440` 字节（2.5 MiB JFFS2 GC 红线） |
| `memory` | `plugins: gate memory:` | 已启用插件 `memory_mb` 之和 + 新插件 ≤ 上限（默认 **32 MiB**，可调上限 **64 MiB**） |
| `conflict` | `plugins: gate conflict:` | 端口/槽位冲突涉及 `:9099`、核心及 DNS `:9090/:7890/:7892/:1053/:1054/:1055`、`dnsmasq :53`、`uuplugin 14554/16363`、`custom_webd 8085/8086` 及 `conflicts`/`requires` 依赖 |

前端应把 `message` 原样展示（已本地化），并按前缀映射图标。

### 6.3 `DELETE /api/v1/plugins/{id}`（需 CSRF）

停止进程 + 按 `files` 清单逐项删除 + 删除配置 + 更新 `plugins.json`（**零残留**）。成功 `200 {"ok": true}`；不存在 `404`。

### 6.4 `POST /api/v1/plugins/{id}/start` / `POST /api/v1/plugins/{id}/stop`（需 CSRF）

成功 `200 {"ok": true}`；失败 `409 start_failed` / `409 stop_failed`。

### 6.5 `POST /api/v1/plugins/{id}/enable` / `POST /api/v1/plugins/{id}/disable`（需 CSRF）

`enable` 会重新执行内存门禁。成功 `200 {"ok": true}`；`409 enable_failed`（附门禁原因）/ `409 disable_failed`。

### 6.6 `GET /api/v1/plugins/{id}/ui-schema`

直接返回该插件的 `ui-schema.json`（**原样字节**，`Content-Type: application/json`）。不存在 `404`。

### 6.7 `ui-schema.json` 规范（前端动态表单）

```json
{
  "version": 1,
  "title": "WireGuard 远程回家",
  "description": "可选说明",
  "sections": [
    {
      "id": "tunnel",
      "title": "隧道",
      "fields": [
        {
          "key": "listen_port",
          "label": "监听端口",
          "type": "number",
          "default": 51820,
          "required": true,
          "min": 1024,
          "max": 65535,
          "step": 1,
          "help": "公网 IPv6 上开放的 UDP 端口",
          "placeholder": "51820",
          "max_length": 0,
          "pattern": "",
          "secret": false,
          "options": []
        }
      ]
    }
  ],
  "fields": []
}
```

**硬性规则**

| 规则 | 说明 |
|---|---|
| `version` | 必须为 `1` |
| `fields` / `sections` | 至少一个；`sections` 与顶层 `fields` 可共存（顶层先渲染） |
| `key` | `^[a-z][a-z0-9_]{0,31}$`，全局唯一 |
| `label` | 必填，≤ 64 字符 |
| `type` | `text` \| `password` \| `multiline` \| `number` \| `boolean` \| `select` |
| `select.options` | 必填，`[{ "value": "...", "label": "..." }]`，`value` 唯一 |
| `number` | `min`/`max`/`step` 为数字；`min ≤ max` |
| `pattern` | 合法 Go RE2 正则；前端可直接用于 `input.pattern` |
| `secret` | `true` 或 `type=password` → 前端不得回显明文；后端也不在 `GET config` 中返回 |
| `max_length` | `0` 表示不限；上限 65536 |
| 未知 key | `PUT config` 时拒绝（`400 invalid_config`） |

**渲染建议**：`boolean` → 开关；`select` → 下拉；`number` → 数字键盘；`multiline` → 文本域；`secret` → 密码框 + 「已保存，留空则不修改」占位。

### 6.8 `GET /api/v1/plugins/{id}/config`

```json
{
  "id": "vpn-wireguard",
  "config": { "listen_port": 51820, "address": "fd00::1/64", "mtu": 1420 },
  "ui_schema": { "...": "" }
}
```

`config` 已合并 schema 默认值。`secret` 字段返回 `""`（表示「未修改」）。

### 6.9 `PUT /api/v1/plugins/{id}/config`（需 CSRF）

```json
{ "config": { "listen_port": 51821, "address": "fd00::2/64" } }
```

后端合并默认值 → 按 `ui-schema` 校验 → 原子落盘。成功：

```json
{ "config": { "listen_port": 51821, "address": "fd00::2/64", "...": "" } }
```

校验失败：`400 {"error":"invalid_config","message":"plugins: field \"listen_port\": must be <= 65535"}`。

---

## 7. 通知中心（`notify-center`）

### 7.1 `GET /api/v1/notifications`

```json
{
  "cooldown_minutes": 10,
  "preferences": {
    "pcdn_ratio": true,
    "safe_mode": true,
    "core_crash": true,
    "plugin_low_space": true
  },
  "channels": [
    { "id": "pushplus", "enabled": true, "target": "token:abc…xyz" },
    { "id": "serverchan", "enabled": false, "target": "" },
    { "id": "wecom", "enabled": true, "target": "https://qyapi.weixin.qq.com/…" },
    { "id": "bark", "enabled": false, "target": "" },
    { "id": "telegram", "enabled": false, "target": "" },
    { "id": "webhook", "enabled": false, "target": "" }
  ],
  "history": [
    { "time": "2026-12-13T11:25:00Z", "event": "pcdn_ratio", "channel": "pushplus", "ok": true, "error": "" }
  ]
}
```

* `target` **永远脱敏**（`abc…xyz` / `https://host/…`）；真实密钥只在服务端。
* 事件类型：`pcdn_ratio`（异常上传）、`safe_mode`、`core_crash`、`plugin_low_space`、`test`。

### 7.2 `PATCH /api/v1/notifications`（需 CSRF）

```json
{
  "cooldown_minutes": 15,
  "preferences": { "pcdn_ratio": false },
  "channels": {
    "telegram": { "enabled": true, "token": "123:ABC", "chat_id": "42" },
    "webhook": { "enabled": true, "url": "https://example.com/hook" },
    "bark": { "enabled": true, "token": "barkkey", "group": "zteplus" }
  }
}
```

`ChannelConfig` 字段：`enabled`、`token`、`url`、`chat_id`、`topic`、`group`。成功返回最新视图（同 §7.1）。

### 7.3 `POST /api/v1/notifications/test`（需 CSRF）

```json
{ "channel": "telegram" }
```

成功 `200 {"ok": true}`（同时写入 `history`）；未启用/投递失败 `502 {"error":"delivery_failed"}`。

---

## 8. 安全、厂商共存、存储

### 8.1 `GET /api/v1/security`

```json
{
  "sec_guard": true,
  "protected_ports": [8085, 8086],
  "lan_cidr": "192.168.5.0/24",
  "silent_upgrade": {
    "known": true,
    "auto_upgrade": 0,
    "scheduled_upgrade": 0,
    "timer_switch": 0,
    "upgrade_user_cfg_en": 0,
    "all_locked": true,
    "read_only": true,
    "error": ""
  },
  "last_check": "2026-12-13T12:00:00Z"
}
```

* `sec_guard`：`ZTEPLUS_SEC_GUARD` 是否存在且完整（**独立于代理模式**）。
* `silent_upgrade`：只读探测 4B8 四项静默升级开关；`read_only` 恒为 `true`（本程序**绝不写入**）。
* `known=false` 时前端显示「无法读取（非 4B8 或 sendcmd 不可用）」而不是「安全」。

### 8.2 `GET /api/v1/vendors`

```json
{
  "uu": { "detected": true, "running": true, "pids": [1832], "ports": [14554, 16363], "state": "coexist" },
  "wanchen": { "detected": true, "running": true, "pids": [1840], "ports": [], "state": "coexist" },
  "uu_ports": [14554, 16363],
  "conflict": false,
  "recommended_action": "使用原厂加速的游戏机可设为纯净直连，跳过代理和 DNS 过滤。"
}
```

运行状态来自原厂进程，约每 30 秒更新一次。两个进程同时运行时，`conflict` 仍为 `false`。

### 8.3 `GET /api/v1/storage`

返回 §2.1 的 `storage` 对象。`plugin_free_bytes < plugin_floor_bytes` 时前端必须显示红色告警。

---

## 9. Home Assistant 桥接（独立 Bearer token）

* 鉴权：`Authorization: Bearer <HA token>`，token 位于 `/Plugin/zteplus/config/config.json` 的 `auth.ha_token`（前端不提供读取接口，避免泄露）。
* 与 session/CSRF **完全独立**；错误 token → `401 {"error":"unauthorized"}`。

### 9.1 `GET /api/v1/ha/state`

```json
{
  "presence": { "online": true, "macs": ["02:11:22:33:44:01", "02:11:22:33:44:04"] },
  "wan": { "...": "见 §2.1 wan" },
  "proxy_mode": "hybrid",
  "adblock": { "...": "见 §2.1 adblock" },
  "safe_mode": false,
  "devices": [ { "...": "见 §3.1" } ],
  "updated_at": "2026-12-13T12:00:00Z"
}
```

### 9.2 `POST /api/v1/ha/action`

```json
{ "action": "wol", "mac": "02:aa:bb:cc:dd:01" }
```

| `action` | 额外字段 | 行为 |
|---|---|---|
| `wol` | `mac`（必填） | 发送 UDP 魔术包到 `255.255.255.255:9` |
| `proxy_mode` | `mode`（必填） | 等价 §4.2 |
| `adblock_pause` | `minutes`（可选，默认 5） | 等价 §5.2 |
| `adblock_resume` | — | 等价 §5.3 |
| `adblock_toggle` | — | 暂停↔恢复 |
| `state` | — | 无副作用，返回当前状态 |

成功：`200 {"ok": true, "state": { "...": "§9.1" }}`；非法 action/缺字段 `400 action_failed`。

### 9.3 `GET / POST / DELETE /api/v1/system/ha-token`（别名 `/api/v1/ha/token` · 仅管理员 Session + CSRF）

* `GET`：返回脱敏状态 `{"configured": true, "masked": "abcd…wxyz"}`（绝不返回明文）。
* `POST`：生成或轮换 32 字节 HA Bearer 令牌，明文 `token` 仅本次响应返回一次。
* `DELETE`：清空并永久停用 HA 令牌（写入 `auth.ha_token_disabled=true`），返回 `{"configured": false}`。

---

## 10. 网络唤醒（`wol-pro`）与 IPv6 后缀墙（`ipv6-guard`）

### 10.1 `GET /api/v1/wol`

```json
{
  "devices": [
    { "id": "nas", "name": "书房 NAS", "mac": "02:aa:bb:cc:dd:01", "broadcast": "192.168.5.255", "port": 9 }
  ]
}
```

### 10.2 `POST /api/v1/wol`（需 CSRF）

```json
{ "id": "nas", "name": "书房 NAS", "mac": "02:aa:bb:cc:dd:01", "broadcast": "192.168.5.255", "port": 9 }
```

`id` 可选（缺省 = MAC）；`port` 缺省 `9`；`broadcast` 缺省 `255.255.255.255`。成功 `201` + 该对象。重复 id / 非法 MAC `400 invalid_wol`。

### 10.3 `DELETE /api/v1/wol/{id}`（需 CSRF）

成功 `200 {"ok": true}`；不存在 `404`。

### 10.4 `POST /api/v1/wol/{id}/wake`（需 CSRF）

发送魔术包（6×`FF` + 16×MAC，共 102 字节）。成功 `200 {"ok": true}`；发送失败 `502 wake_failed`。

### 10.5 `GET /api/v1/ipv6`

```json
{
  "rules": [
    { "id": "nas-v6", "name": "NAS 远程访问", "suffix": "::abcd:1234", "ports": [22, 443], "proto": "both", "enabled": true }
  ]
}
```

* `suffix` 只能是**低 64 位**后缀（高 64 位必须全 0），前缀随 PPPoE 重拨自动适配。
* 实际下发为 `ip6tables -d <suffix>/::ffff:ffff:ffff:ffff -p <tcp|udp> -m multiport --dports <ports> -j ACCEPT`，删除同样按 `-S` 完整 spec。

### 10.6 `POST /api/v1/ipv6`（需 CSRF）

```json
{ "name": "摄像头", "suffix": "::beef:1", "ports": [8554, 8555], "proto": "both", "enabled": true }
```

`proto` ∈ `tcp` | `udp` | `both`；`ports` 1..15 个，去重升序。成功 `201` + 该规则。非法后缀（如完整 `2001:db8::1`）→ `400 invalid_ipv6_rule`。

### 10.7 `PATCH / DELETE /api/v1/ipv6/{id}`（需 CSRF）

* `PATCH /api/v1/ipv6/{id}`（别名 `/api/v1/network/ipv6/{id}`）：原地更新已有规则（全部字段可选：`name`/`note`、`suffix`、`ports`、`proto`、`enabled`），立即重算 `ZTEPLUS_IPV6_ALLOW` 链并返回最新规则对象；不存在返回 `404`。
* `DELETE /api/v1/ipv6/{id}`：成功 `200 {"ok": true}`；不存在 `404`。

### 10.8 SideStore 局域网回环反射器（`GET / PATCH /api/v1/sidestore`）

为 iOS SideStore / LocalDevVPN 无线续签提供轻量 `10.7.0.1` 局域网回环反射：创建虚拟 `sidestore` TUN（对端 `10.7.0.1`），交换发往 `10.7.0.1` 的合法局域网 IPv4 包源/目的地址后送回源设备；仅开启 `sidestore` 与 `br0` 接口级转发，**不修改全局 `net.ipv4.ip_forward`**，并在 `filter/FORWARD` 头部维护两条 `iptables v1.4.13` 放行规则。

* `GET /api/v1/sidestore`（需登录）：返回 `SideStoreStatus`：

```json
{
  "enabled": true,
  "running": true,
  "supported": true,
  "iface": "sidestore",
  "target_ip": "10.7.0.1",
  "packets_reflected": 1248,
  "bytes_reflected": 482304,
  "last_active": "2026-12-16T12:00:00Z",
  "error": ""
}
```

* `PATCH /api/v1/sidestore`（需 CSRF）：请求 `{"enabled": true|false}`，持久化 `sidestore.enabled` 并启停反射器，返回最新 `SideStoreStatus`；缺字段 `400 invalid_sidestore`，启动失败 `409 sidestore_failed`。

---

## 11. 恢复与安全模式

### 11.1 `GET /api/v1/recovery`

返回 §2.1 的 `recovery` 对象。

### 11.2 `POST /api/v1/recovery/exit-safe-mode`（需 CSRF）

手动退出安全模式：从 `bypass` 起、拉起核心、探活通过后才挂回接管规则。成功返回最新 `recovery`；失败 `409 exit_safe_mode_failed`。

### 11.3 `POST /api/v1/recovery/simulate-crash`（需 CSRF · **仅 `--dev-mock`**）

生产构建返回 `404 {"error":"not_found"}`。`--dev-mock` 下每次调用模拟一次崩溃；第 3 次（120 秒内）进入安全模式，便于前端联调「首崩即退」「3 次锁定」两条路径。

---

## 12. 系统信息

### 12.1 `GET /api/v1/system/info`

```json
{
  "version": "1.0.0",
  "api_version": "v1",
  "firmware_baseline": "V1.0.0.4B8.8000",
  "model": "BE5100 / ZXSLC SR7100",
  "kernel": "5.4.196",
  "dev_mock": false,
  "uptime_seconds": 7320,
  "features": {
    "hybrid_redirect": true,
    "tun_only": true,
    "real_ip_adblock_dns": true,
    "cpk_plugins": true,
    "ipv6_guard": true,
    "wol": true,
    "ha_bridge": true,
    "telemetry_sse": true,
    "ai_mcp": true
  },
  "limits": {
    "plugin_flash_floor_bytes": 2621440,
    "core_memory_limit_mb": 128,
    "telemetry_history_points": 1440,
    "telemetry_live_points": 120,
    "adblock_log_ring": 500
  }
}
```

### 12.2 `GET /api/v1/system/health`

```json
{ "status": "ok", "time": "2026-12-13T12:00:00Z", "mode": "hybrid", "core_running": true, "safe_mode": false, "sec_guard": true }
```

`status` ∈ `ok` | `degraded`（核心未运行且非 bypass）| `safe_mode`。

**健康条件告警码**（`condition()` 生成，进入 `status.alerts` 与通知中心）：`cpu_high`、`memory_low`、`plugin_low_space`、`dns_down`、`clock_unsynced`（系统时钟早于构建时间，文案「系统时钟早于构建时间（可能停留在 1970），TLS 与加密 DNS 将失效」）、`core_down`、`outlet_down`、`<feed>_feed_error`。条件恢复时自动发一条 `<code>_recovered` 的 info 告警。

### 12.3 `GET / PATCH /api/v1/system/update` — ZTEPlus 自身升级状态与策略（需登录）

`GET /api/v1/system/update` 返回 `UpdateStatus`：

```json
{
  "version": "1.0.0",
  "build": "1.0.0+release",
  "package_path": "/Plugin/zteplus/bin/zteplus.xz",
  "package_exists": true,
  "package_sha256": "...",
  "package_size": 2936012,
  "backup": {
    "path": "/Plugin/zteplus/bin/zteplus.xz.prev",
    "exists": true,
    "size": 2901000,
    "sha256": "...",
    "version": "1.0.0",
    "mod_time": "2026-12-16T00:00:00Z"
  },
  "state": {
    "pending": false,
    "previous_sha256": "...",
    "previous_version": "1.0.0",
    "target_sha256": "...",
    "target_version": "1.0.1",
    "applied_at": "2026-12-16T00:00:00Z",
    "boot_attempts": 1,
    "confirmed_at": "2026-12-16T00:00:35Z",
    "last_rollback_reason": ""
  },
  "pending": false,
  "last_check": {
    "current_version": "1.0.0",
    "manifest_url": "https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json",
    "latest_version": "1.0.1",
    "notes": "release notes",
    "url": "https://github.com/MiohalationM/zteplus/releases/download/v1.0.1/zteplus.xz",
    "sha256": "...",
    "size": 2950000,
    "has_update": true,
    "comparison": 1,
    "checked_at": "2026-12-16T00:00:00Z"
  },
  "manifest_url": "https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json",
  "default_manifest_url": "https://github.com/MiohalationM/zteplus/releases/latest/download/manifest.json",
  "online_enabled": true,
  "auto_check": true,
  "reclaimable_bytes": 2901080
}
```

* `PATCH /api/v1/system/update`（需 CSRF）：可选修改 `online_enabled`（是否允许在线检测与拉取）、`auto_check`（每日定时检查）与 `manifest_url`，返回最新 `UpdateStatus`。
* `zteplus.xz` 位于 `<BinDir>`（生产默认 `/Plugin/zteplus/bin`），单槽备份为 `zteplus.xz.prev` + `zteplus.xz.prev.sha256`，事务状态为 `update-state.json`。
* **1× 零拷贝硬链接备份/回退**：备份与回退均优先在同一文件系统内创建硬链接再原子 `rename`（备份/回退阶段对 JFFS2 零额外数据块占用，仅在文件系统不支持硬链接时回退至原子复制并提前校验空间底线）。
* `reclaimable_bytes` 为删除 `.prev` / `.prev.sha256` 后可释放的 `/Plugin` 字节数；`pending=true` 时禁止删除备份。

### 12.4 自身升级 API（全部 `authMutate`，CSRF + Same-Origin）

| 端点 | 请求 | 响应 / 说明 |
|---|---|---|
| `POST /api/v1/system/update/check` | `{ "manifest_url": "https://..." }`（可选，缺省使用 `config.update.manifest_url`） | 返回 `UpdateCheck`（`latest_version/published_at/notes/url/sha256/size/has_update/comparison`）。仅拉取不超过 64 KiB 的 JSON 清单，**绝不自动下载或应用**；仅允许 HTTPS 443 并执行公网地址/SSRF 校验（最多跟随 3 次同策略重定向） |
| `POST /api/v1/system/update/preview` | `multipart/form-data`：`package`（必填 `.xz`，≤5 MiB）、`signature`（可选文本或 `.sig` 文件）、可选 `version/build/notes/sha256`；或 JSON `{ "action":"fetch", "manifest_url":"https://...", "url":"https://...", "sha256":"...", "signature":"..." }` | 返回 `UpdatePreview`（含 10 分钟有效的 `confirm` 令牌）。全部门禁：压缩包 ≤5 MiB、XZ 流标志必须 CRC32（拒绝 CRC64）、解压后 ≤24 MiB、`plugins.InspectELF` 静态 AArch64（`Machine==183 && InterpCount==0`）、`/Plugin` 扣除升级峰值（1× 新包 + 元数据）后仍 ≥ `plugin_floor_bytes`；**单文件内嵌签名验签**：未提供外部 `signature` 时自动检查解压二进制末尾 **80 字节 `ZTEPSIG1` Ed25519 尾标**（`8B "ZTEPSIG1" + 64B Ed25519 签名 + 8B "ZTEPSIG1"`，对尾标之前全部 ELF 字节验签；公钥优先读取 `update.public_key_path` / `update.release_pubkey_path` / `plugins.public_key_path`，缺省使用内置发布公钥）；未签名包绝不执行，仅静态解析 Go buildinfo 提取版本号。暂存文件只写 `RuntimeDir/tmp` |
| `POST /api/v1/system/update/apply` | `{ "confirm": "<preview.confirm>" }` | 二次校验一次性令牌、过期时间与暂存包/二进制 SHA-256；通过 **1× 零拷贝硬链接**将现网 `zteplus.xz` 备份至 `.prev` 并写 `.prev.sha256`，写 `update-state.json`（`pending=true, boot_attempts=0`），原子替换现网包并写入 `<RuntimeDir>/bin/zteplus.next`，响应后调用 `server.Config.Restart` 平滑重启 |
| `POST /api/v1/system/update/confirm` | 空 | 清除 `pending`、解除 `HTTP 423` 只读试用保护并写入 `confirmed_at`（也可由新版健康运行 **35 秒**且未进入 `safe_mode` 的后台计时器自动确认） |
| `POST /api/v1/system/update/rollback` | 可选 `{ "reason": "..." }` | 校验 `.prev` 与 `.prev.sha256` 完整匹配，解压校验旧二进制，通过 **1× 硬链接**原子还原现网 `zteplus.xz/.sha256`，清除 `pending` 并记录 `last_rollback_reason`，写 `zteplus.next` 并重启 |
| `DELETE /api/v1/system/update/backup` | — | 删除 `.prev` 与 `.prev.sha256` 释放空间；`pending=true` 时返回 `409 update_failed` |

* **35 秒只读试用保护**：应用升级后（`update_pending == true`），集中式 HTTP 中间件与 MCP `PreWriteCheck` 阻止所有配置与状态变更写入并返回 **`HTTP 423 update_pending_readonly`**（详见 §1.2），从而保证试用期内配置零脏写、回退旧版后配置 100% 保持原貌，无需额外维护 `config.json` 备份快照。
* 所有 `/system/update*` 错误返回 `{"error":"update_failed"|"update_rejected"|"invalid_upload"|"missing_package"|"invalid_package"|"invalid_signature"|"invalid_action","message":"..."}`。
* 启动级自动回退由 `scripts/init.sh` 完成：检测到 `update-state.json` 的 `"pending": true` 时，若新包 SHA/解压失败或新版 daemon 在 **30 秒**内非 0 退出且存在有效 `.prev` + `.prev.sha256`，自动还原包文件、更新状态为 `pending=false` 并记录回退原因，再重新解压拉起旧版。
* `main.go` 重启路径会先把 `<RuntimeDir>/bin/zteplus.next` 原子 `os.Rename` 覆盖 `<RuntimeDir>/bin/zteplus` 再 `syscall.Exec`。

### 12.5 `POST /api/v1/system/onboarding` — 首次安装引导（需 CSRF）

请求 `{ "action": "complete" | "dismiss" | "reopen" }`，返回 `model.OnboardingStatus`：

```json
{
  "needed": false,
  "completed": true,
  "has_subscription": true,
  "smart_routing": true,
  "has_adblock": true
}
```

* 状态持久化在 `config.auth.onboarding_done` / `onboarding_dismissed`（均 `omitempty`，旧配置缺省为 false 零报错）。
* 老用户免打扰：`onboarding_done || onboarding_dismissed` 为真，或已配置任意订阅源/手动节点/导入广告列表时 `needed=false`；全新空安装为 `needed=true`。
* 前端 4 步向导直接复用既有稳定 API：`/feeds/proxy`、`/proxy/outlet`、`/feeds/adblock`、`/system/onboarding`；`--dev-mock` 默认有示例订阅故 `needed=false`，调用 `reopen` 可随时测试完整向导。

### 12.5.1 `POST /api/v1/system/clock/sync` — 一键同步时钟（`authMutate` + CSRF）

空请求体。重新执行**仅向前**的 `clock.Guard.CheckStartup`：先钳制到构建时间，再尝试一次 SNTP；**绝不回拨系统时间**。成功后更新 `a.clockRes`、刷新 `clock_unsynced` 健康条件，返回 `model.ClockStatus`（与 `status.clock` 同构）：

```json
{
  "time": "2026-12-15T11:50:00Z",
  "build_epoch": "2026-12-13T00:00:00Z",
  "clamped": true,
  "sntp_ok": true,
  "suspect": false,
  "error": ""
}
```

* 失败返回 `409 {"error":"clock_sync_failed","message":"..."}`。
* `--dev-mock` 与只读冒烟模式只报告状态、不写系统时钟。

### 12.5.2 `POST /api/v1/system/doctor` — 一键网络体检（`authMutate` + CSRF）

空请求体。运行 5 项有界检查（单项 ≤ 2.5 s，整体 ≤ 8 s），全部探针可通过 `app.Options` 注入以便离线单测：

| id | 名称 | 判定 |
|---|---|---|
| `clock` | 系统时钟 | `< BuildEpoch` → `fail`；`clamped && !sntp_ok` → `warn`；否则 `ok` |
| `wan` | 外网链路 | WAN 状态 + TCP 探测 `223.5.5.5:443`（2.5 s） |
| `dns` | DNS 解析与去广告 | `:1054`/`:1055` 运行态 + 实时 A 查询 + 上游熔断 |
| `proxy` | 代理核心与出口 | `bypass` → `ok`；`safe_mode` → `fail`；否则核心存活/探活/出口失败/订阅错误 |
| `rules` | 分流规则与存储 | 大陆 IP `.mrs` 就绪 + 广告规则数 + `/Plugin` 空间 vs 底线 |

```json
{
  "checked_at": "2026-12-15T11:50:00Z",
  "overall": "warn",
  "duration_ms": 412,
  "checks": [
    { "id": "clock", "label": "系统时钟", "status": "ok", "summary": "时钟正常",
      "detail": "当前 2026-12-15T11:50:00Z", "latency_ms": 0 },
    { "id": "dns", "label": "DNS 解析与去广告", "status": "warn",
      "summary": "DNS 可用，但部分上游熔断", "suggestion": "在「DNS 优选」中测速并套用最快组合" }
  ]
}
```

`overall` ∈ `ok | warn | fail`（任一项 `fail` 即 `fail`，否则任一项 `warn` 即 `warn`）；`status` 同集合。

### 12.5.3 `POST /api/v1/system/diagnostics/export` — 脱敏诊断包（`authMutate` + CSRF）

请求 `{ "include_doctor": true }`（可选，缺省 `true`）。**完全在内存中**生成 ≤ 512 KiB 的格式化 JSON，零闪存写入，返回：

```json
{
  "filename": "zteplus-diag-20261215-195000.json",
  "generated_at": "2026-12-15T11:50:00Z",
  "size_bytes": 4200,
  "redacted_fields": ["auth", "core.api_secret", "subscriptions", "notifications",
                      "devices.mac", "wol.mac", "proxy.sites", "dns.hosts", "dns.query_logs"],
  "content": "{ ... }"
}
```

**严格白名单**：`meta`、`clock`、`doctor`（可关）、`status`（mode/safe_mode/recovery/storage/dataplane/core/daemon RSS/stewards/vendor/active_alerts）、`dns`（strategy/stock_fallback/cache/anti_pollution/anti_dot/quic_reject/`hosts_count`/上游健康；自建上游地址脱敏为 `custom-doh|custom-dot|custom-plain`，原厂显示 `stock`）、`feeds`（count/hours/updated/failure_stage）、`adblock`（开关与计数）、`devices_summary`（仅总数/在线/暂停/角色分布）、`self_update`（state/backup 存在性）、`china_ip_rules`（exists/size/`sha256_prefix`/rules_count/loaded_rules/runtime_ready）、`recent_alerts`（最近 30 条，URL/IPv4/MAC/长令牌已擦除）。

**绝不包含**：口令哈希、HA token、API secret、订阅 URL/节点名、通知 URL/token/邮箱、MAC 地址、客户端 IP、自定义 `proxy.sites` 域名、自定义 `dns.hosts` 域名/IP、单条 DNS 查询日志。由 `TestDiagnosticBundleRedactsSecrets` 用 canary 断言逐项证明零泄漏。

### 12.5.4 `POST /api/v1/system/backup` — 可选口令便携配置备份与恢复（`authMutate` + CSRF）

仅导出与设备无关的可移植业务配置，完整覆盖：代理模式与分流策略、网站例外与场景策略、4 槽双跳代理链、4 槽代理订阅、DNS 优选与内网 Hosts、16 槽广告列表与手动黑白名单、设备策略、WOL、IPv6 后缀放行规则与 SideStore 开关（**绝不包含**登录口令、会话密钥、AI/HA 令牌、本机路径与 `.cpk` 二进制）。支持**可选口令**（无 10 字符限制）：

* **留空口令**：导出明文容器 **`ZTEP0`**（`.zteplus`），恢复时无需输入口令；
* **非空任意长度口令**：导出加密容器 **`ZTEP1`**（5B 魔数 + 16B 随机盐 + `AES-256-GCM` 密文，密钥由 `PBKDF2-HMAC-SHA256` 600,000 次迭代派生）。

整包上限 14 MiB（Web 上传校验 20 MiB）；并发调用返回 `409 backup_busy`。

| `action` | 请求字段 | 行为与响应 |
|---|---|---|
| `export` | `password`（可选，留空生成 `ZTEP0`，非空生成 `ZTEP1`） | 返回 `{"data":"<base64 容器>"}` |
| `preview` | `password`（`ZTEP0` 可留空，`ZTEP1` 必填）、`data`（base64） | 校验配置上限、设备限制与广告规则合并结果，签发 10 分钟有效的 `confirm` 令牌，返回摘要统计（`routing`/`site_count`/`automatic`/`encrypted`/`proxy_enabled`/`proxy_mode`/`dns_enabled`/`dns_upstreams`/`hosts`/`adblock_enabled`/`ipv6_rules`/`sidestore_enabled`/`created`/`devices`/`paused`/`sources`/`lists`/`rules`/`chains`/`wol`/`confirm`） |
| `restore` | `password`、`data`、`confirm` | 校验令牌与 SHA-256，写掉电恢复日志 `.settings-restore/journal` 并原子提交配置与订阅快照，响应 `200` 后平滑重启生效 |

### 12.5.5 路由器内置配置快照（`/api/v1/system/snapshots`）

提供路由器本机 **5 槽位 / 512 KiB** 闪存预算的可移植配置快照，支持锁定打底快照（如 `baseline`，防自动轮转淘汰）、差异对比预览、热恢复（能热重载则免重启；恢复前自动写入一份滚动保护快照 **`auto-before-restore`**）与 `.zteplus` 文件下载，同时与 MCP 工具 `config_backups_list`、`config_backup` 及 `config_push`（默认 `auto_backup=true`、fail-closed 保护快照与中途失败自动热回滚）打通：

| 端点 | 方法 | 鉴权 | 说明 |
|---|---|---|---|
| `/api/v1/system/snapshots` | `GET` | `authRead` | 返回 `SnapshotListResult`：`snapshots`（每项含 `id`/`name`/`note`/`source`: `manual`\|`ai`\|`auto`、`pinned`/`created_at`/`size_bytes`/`sha256`/`version`/`routing`/`proxy_mode`/`proxy_enabled`/`dns_enabled`/`adblock_enabled`/`sidestore_enabled`/`devices`/`sources`/`lists`/`rules`/`chains`/`wol`/`ipv6_rules`）、`count`、`max_count`（`5`）、`total_bytes`、`max_bytes`（`524288`）、`has_baseline` |
| `/api/v1/system/snapshots` | `POST` | `authMutate` | 请求 `{ "name": "baseline", "note": "可选备注", "pinned": true }`（全部可选，亦兼容 `"pin"`），返回 `201 Created` 与新 `ConfigSnapshot`（超出 5 槽或 512 KiB 预算时仅淘汰最旧的未锁定快照，绝不淘汰已锁定快照） |
| `/api/v1/system/snapshots/{id}/pin` | `POST` | `authMutate` | 切换快照锁定状态：请求 `{ "pinned": true\|false }`（亦兼容 `"pin"`），返回更新后的 `ConfigSnapshot` |
| `/api/v1/system/snapshots/{id}/preview` | `POST` | `authMutate` | 对比指定快照与当前运行配置，返回 `SnapshotPreviewResult`：`{ "snapshot": ..., "summary": BackupResult, "changes": ["..."], "valid": true }` |
| `/api/v1/system/snapshots/{id}/restore` | `POST` | `authMutate` | 先自动保存当前运行状态为滚动保护快照 **`auto-before-restore`**（防止误恢复不可逆），再原子提交目标快照并在进程内热重载各子系统（免重启、不断开活跃 MCP 会话）；返回 `SnapshotRestoreResult`：`{ "restored": true, "restarted": false, "snapshot": ..., "summary": BackupResult, "changes": [...], "warnings": [...] }` |
| `/api/v1/system/snapshots/{id}/download` | `GET` | `authRead` | 将该快照以明文 `ZTEP0` Base64 `.zteplus` 附件（`zteplus-snapshot-{id}.zteplus`）下载至本机 |
| `/api/v1/system/snapshots/{id}` | `DELETE` | `authMutate` | 删除指定快照；已锁定快照需附加 `?force=1`（或 `?force=true`）确认删除 |

### 12.6 核心三套 `.mrs` 分流规则库（`/api/v1/rules/{china-ip,china-domain,gfw}`）

以下三套核心规则库共用同一组接口与数据结构（`ChinaIPStatus` / `ChinaIPRequest` / `ChinaIPPreview` / `ChinaIPApplyResult`），单文件上限 **`4 MiB`**，均内置 **jsDelivr / Fastly / GitHub** 三镜像预设与每周自动更新（`interval_hours: 24..720`，默认 `168`）：

| 端点 | 默认落盘路径 | 对应 MetaCubeX 规则集 |
|---|---|---|
| `/api/v1/rules/china-ip` | `/Plugin/zteplus/rules/china-ip.mrs` | `geo/geoip/cn.mrs`（大陆 IP） |
| `/api/v1/rules/china-domain` | `/Plugin/zteplus/rules/china-domain.mrs` | `geo/geosite/cn.mrs`（国内全量域名） |
| `/api/v1/rules/gfw` | `/Plugin/zteplus/rules/gfw.mrs` | `geo/geosite/gfw.mrs`（海外加速名单） |

`GET`（需登录）返回：

```json
{
  "path": "/Plugin/zteplus/rules/china-ip.mrs",
  "exists": true,
  "size": 126000,
  "sha256": "...",
  "mod_time": "2026-12-16T00:00:00Z",
  "rules_count": 5431,
  "loaded_rules": 5431,
  "backup": {
    "path": "/Plugin/zteplus/rules/china-ip.mrs.prev",
    "exists": true,
    "size": 120000,
    "sha256": "...",
    "mod_time": "2026-12-15T00:00:00Z"
  },
  "runtime_path": "/var/run/zteplus/rules/china-ip.mrs",
  "runtime_ready": true,
  "plugin_free_bytes": 22564480,
  "plugin_floor_bytes": 2621440,
  "presets": [
    {
      "id": "metacubex-jsdelivr",
      "name": "MetaCubeX 大陆 IP（jsDelivr 加速）",
      "url": "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geoip/cn.mrs",
      "note": "jsDelivr 国内 CDN 加速，下载更快"
    }
  ],
  "auto_update": true,
  "preset_id": "metacubex-jsdelivr",
  "interval_hours": 168,
  "last_check": "2026-12-16T00:00:00Z",
  "next_check": "2026-12-23T00:00:00Z",
  "last_error": ""
}
```

`POST`（需 CSRF + Same-Origin）：

* `preview`：`multipart/form-data` 上传 `file`/`package`（`.mrs`，≤4 MiB），或 JSON `{ "action":"preview", "url":"https://...", "sha256":"可选" }`，暂存至 `RuntimeDir/tmp` 并返回 10 分钟有效的 `confirm` 令牌。
* `update`：`{ "action":"update", "preset_id":"可选", "url":"可选" }`，一键从所选预设或镜像拉取更新；若 SHA-256 与现网一致则零闪存写入并返回 `{"ok":true,"unchanged":true,"status":...}`，变更时经核心 `PUT /providers/rules/<name>` 原地热更新。
* `apply`：`{ "action":"apply", "confirm":"..." }`，校验令牌与 SHA-256，备份旧 `.mrs` 至 `.prev` 并原子替换后热重载核心；失败自动回滚。
* `rollback`：`{ "action":"rollback", "reason":"可选" }`，原子还原 `.prev` 并热重载核心。
* `settings`：`{ "action":"settings", "auto_update":true, "preset_id":"...", "interval_hours":168 }`，保存定时更新配置并返回最新状态。

### 12.7 场景与自定义 `.mrs` 规则集（`/api/v1/rules/custom`）

支持最多 **`MaxCustomRuleSets = 16`** 套额外 `.mrs` 规则集（`domain` 或 `ipcidr`），每套可绑定独立出口 `exit` / `action`：`direct` | `proxy` | `ZTEPLUS-R1..R4`（双跳代理链）| `region:<CC>`（国家/地区自动组）| 指定节点名。后端内置 **8 套精选轻量场景预设**：`ai`、`tiktok`、`netflix`、`disney`、`youtube`、`telegram`、`paypal`、`scholar`。

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/v1/rules/custom` | `GET` | 返回 `CustomRuleSetsView`：`max_items`（16）、`mirror`（`jsdelivr` \| `fastly` \| `github`）、已装 `items`（每项含 `id`/`name`/`behavior`/`preset_id`/`url`/`action`/`enabled`/`exists`/`size`/`sha256`/`rules_count`/`loaded_rules`/`current_outlet`/`last_error`）、8 套内置 `presets` 与 `/Plugin` 空间信息。 |
| `/api/v1/rules/custom` | `POST` | 支持 JSON：`action="add"`（按 `preset_id` 或 `url` 下载添加）、`action="batch_presets"`（传 `presets: [...]` + 可选 `mirror`/`exit` 批量添加场景预设）、`action="refresh_all"`（按镜像顺序刷新全部在线自定义规则集）；或 `multipart/form-data` 上传本地 `.mrs`（`file`/`package` ≤4 MiB，附 `id`/`name`/`behavior`/`exit`）。成功返回最新 `CustomRuleSetsView`。 |
| `/api/v1/rules/custom/{id}` | `PATCH` | 修改指定规则集的 `name`、`exit`、`url`、`enabled`、`refresh: true`（或 multipart 替换 `.mrs` 文件），原地热重载并返回最新 `CustomRuleSetsView`。 |
| `/api/v1/rules/custom/{id}` | `DELETE` | 删除规则集记录及本地/运行期 `.mrs` 文件并热重载，返回最新 `CustomRuleSetsView`。 |

---

## 13. 轻量 DNS 优选与加密上游（`/api/v1/dns`）

> 目标：在 BE5100（双核 ARM64 / 512 MiB / 30 MiB JFFS2 / 无 `/etc/ssl/certs`）上提供**开箱即用、零砖机风险**的 DNS 优选。仅作用于 `:1054` 真 IP 解析器；`:1055` 智能路径（转发到 `meow-rs :1053` Fake-IP）**永不**读写该缓存或绕过 `meow-rs`。

### 13.1 数据模型

```go
type DNSUpstream struct {
  ID      string `json:"id"`      // [a-z0-9_-]，唯一
  Name    string `json:"name"`    // ≤ 48 runes，无控制字符
  Address string `json:"address"` // "stock" | https:// DoH | tls:// DoT | ip:port
  Role    string `json:"role"`    // domestic | overseas
  Enabled bool   `json:"enabled"`
}

type DNSConfig struct {
  Strategy       string        `json:"strategy"`                 // fastest(默认) | race | failover
  Upstreams      []DNSUpstream `json:"upstreams"`                // 最多 12 个（MaxDNSUpstreams=12）
  StockFallback  bool          `json:"stock_fallback"`           // 默认 true
  CacheEnabled   bool          `json:"cache_enabled"`            // 默认 true
  CacheSize      int           `json:"cache_size"`               // 默认 2048，范围 [256..8192]
  MinTTL         int           `json:"min_ttl"`                  // 默认 30，范围 [0..300]
  MaxTTL         int           `json:"max_ttl"`                  // 默认 600，范围 [30..86400]
  AntiPollution  bool          `json:"anti_pollution"`           // 默认 false
  Hosts          []DNSHost     `json:"hosts,omitempty"`          // 内网域名覆写，最多 256 条（MaxDNSHosts=256）
  AutoProbeHours int           `json:"auto_probe_hours,omitempty"` // 0=关闭(默认)，或 1..168 小时定时测速
  AutoApply      bool          `json:"auto_apply,omitempty"`     // 默认 false；仅 AutoProbeHours>0 时有效
}

type DNSHost struct {
  Domain  string `json:"domain"`           // 小写、去尾点、1..253 字符、合法 DNS 标签
  IP      string `json:"ip"`               // 合法 IPv4 或全局 IPv6（拒绝 0.0.0.0/组播/IPv4-mapped）
  Enabled bool   `json:"enabled"`
  Note    string `json:"note,omitempty"`   // ≤ 64 runes，无控制字符
}
```

**校验规则**：`Strategy ∈ {"",fastest,race,failover}`；`len(Upstreams) ≤ 12`（`MaxDNSUpstreams = 12`）；ID 唯一且仅 `[a-z0-9_-]`；`Role ∈ {domestic,overseas}`；DoH 无 userinfo/fragment 且必须带查询路径；DoT 仅 `tls://host[:port]`（默认 `:853`）；国内明文允许本机/私网任意端口及公网单播 IPv4/IPv6 的 `:53` 端口；加密上游必须是**公网** IP/域名（拒绝私网/环回，防 SSRF），**海外上游强制 DoH/DoT**；**至少 1 个已启用的 `domestic` 上游，或 `StockFallback == true`**（防断网）；`CacheSize ∈ [256..8192]`；`MinTTL ≤ MaxTTL`；`AutoProbeHours ∈ {0} ∪ [1..168]`（为 `0` 时自动归一化 `AutoApply = false`）。`len(Hosts) ≤ 256`（`MaxDNSHosts = 256`）；`Domain` 规范化后唯一，拒绝 IP 字面量、通配符、空白与控制字符；`Note` ≤ 64 runes 且无控制字符。

**定期自动测速与迟滞自动应用（`auto_probe_hours` / `auto_apply`）**：

* 运行状态仅存于 tmpfs（`<RuntimeDir>/dns-autoprobe-state.json`），零闪存写入。
* 开启 `auto_apply` 后，仅当候选较当前最优延迟提升 **≥ 20%** 且绝对优势 **≥ 15 ms（国内）/ 25 ms（海外）**、通过次域名二次复测确认（国内 `www.qq.com` / 海外 `one.one.one.one`）且不在 60 分钟冷却期内时，才自动切换上游。

**向后兼容**：旧版 `config.json` 无 `"dns"` 键时落到 `strategy=fastest, stock_fallback=true, cache_enabled=true, cache_size=2048, min_ttl=30, max_ttl=600, anti_pollution=false, auto_probe_hours=0, auto_apply=false`。显式写入的 `false` 会被保留。`hosts` 缺省为空表，旧配置照常启动。

**内网域名覆写（`dns.hosts`）**：`:1054` 真实 IP 与 `:1055` 智能过滤**共享**同一张覆写表（挂在 policy Server 上），匹配的域名在进入拦截判定、上游转发和缓存之前就地应答：

* IPv4 覆写 + `QType=A(1)` → 立即返回 RFC 1035 `A` 记录（`NOERROR`，TTL 60 s）。
* IPv6 覆写 + `QType=AAAA(28)` → 立即返回 `AAAA` 记录（`NOERROR`，TTL 60 s）。
* 其余任何 `QType`（IPv4 主机的 `AAAA`、IPv6 主机的 `A`、`HTTPS(65)` 等）→ 立即返回 `NOERROR` 空应答（NODATA，ANCOUNT=0），**避免 Hairpin NAT 域名泄露公网 AAAA/HTTPS 记录**。
* 日志固定为 `Action:"allowed"`、`RCode:0`、`Reason:"lan host"`，既有去广告筛选与统计 100% 兼容。
* `:1055` 上命中的内网域名**直接返回真实 LAN IP**，不转发到 `meow-rs :1053` Fake-IP；未命中的查询仍严格走 `meow-rs`，且绝不读写 `:1054` 缓存。
* 仅修改 `hosts` **不会**触发 `meow-rs` 核心重载（`dnsNeedsCoreReload` 保持 false）；编辑后即时 `SetHosts` 并清空 `:1054` 缓存。


### 13.2 `GET /api/v1/dns`（`authRead`）

```json
{
  "config": {
    "strategy": "fastest",
    "upstreams": [{ "...": "" }],
    "stock_fallback": true,
    "cache_enabled": true,
    "cache_size": 2048,
    "min_ttl": 30,
    "max_ttl": 600,
    "anti_pollution": false,
    "anti_dot": false,
    "quic_reject": true,
    "auto_probe_hours": 24,
    "auto_apply": false,
    "hosts": [{ "domain": "nas.lan", "ip": "192.168.5.10", "enabled": true, "note": "书房 NAS" }]
  },
  "presets": [
    {
      "id": "alidns-doh",
      "name": "阿里 DNS (DoH)",
      "address": "https://223.5.5.5/dns-query",
      "role": "domestic",
      "protocol": "doh",
      "group": "domestic_encrypted",
      "provider": "阿里 DNS",
      "tags": ["三网", "推荐"],
      "note": "三网通用低延迟主力"
    }
  ],
  "upstreams_health": [
    {
      "id": "alidns-doh",
      "queries": 128,
      "errors": 0,
      "consecutive_fails": 0,
      "ewma_ms": 23.4,
      "last_rtt_ms": 21,
      "last_ok": "2026-12-16T10:00:00Z",
      "tripped": false,
      "success_rate": 1.0
    }
  ],
  "cache": { "entries": 137, "capacity": 2048, "hits": 1240, "misses": 312, "hit_rate": 0.799 },
  "effective_stock": "192.168.5.1:53",
  "running": true,
  "smart_running": true,
  "applied_strategy": "fastest",
  "resolver_active": true,
  "proxy_ready": true,
  "proxy_mode": "hybrid",
  "active_scope": "smart_and_real",
  "dns_capture_active": true,
  "last_auto_probe_at": "2026-12-16T08:00:00Z",
  "next_auto_probe_at": "2026-12-17T08:00:00Z",
  "last_auto_apply_at": "",
  "last_auto_apply_status": "kept",
  "last_auto_apply_summary": "当前上游已是最优",
  "auto_probe_running": false
}
```

**内置 39 个实测预设分组**（后端随 `GET /api/v1/dns` 下发，含 `protocol`、`group`、`provider`、`tags`，前端免硬编码）：

| `group` | 数量 | 协议与范围 | 代表提供商 |
|---|---:|---|---|
| `domestic_encrypted` | 12 | 国内加密 DoH / DoT | 阿里 DNS（主/备）、腾讯 DNSPod（主/备）、360 安全 DNS、OneDNS |
| `domestic_udp` | 13 | 国内三网高速公网明文 UDP `:53` | 114DNS（主/备/安全）、火山引擎（主/备）、百度、阿里、DNSPod、360 电信/联通、OneDNS |
| `overseas` | 14 | 经代理出口防污染 DoH / DoT | Cloudflare（主/备）、Google（主/备）、Quad9、AdGuard DNS、OpenDNS、Control D、NextDNS |

### 13.3 `PATCH /api/v1/dns`（`authMutate`）

请求体为部分字段（省略即不变）：`strategy`、`upstreams`、`hosts`、`stock_fallback`、`cache_enabled`、`cache_size`、`min_ttl`、`max_ttl`、`anti_pollution`、`anti_dot`、`quic_reject`、`auto_probe_hours`、`auto_apply`。成功返回与 `GET` 相同的结构。

**事务性**：先校验 → 持久化 `config.json` → 热更新 `dnsguard` 运行态（含 `SetHosts`）与定时巡检计划 → 若 `anti_dot`/`quic_reject` 或独立 DNS 接管状态变化则同步 dataplane → 若 `meow-rs` 正在运行（非 `bypass`）则重建并校验/热重载核心配置。任一步骤失败自动回滚持久化配置、`dnsguard` 运行态（含内网域名表）与 dataplane 开关，并返回 `400 {"error":"invalid_dns","message":"..."}`。仅修改 `hosts` 或 `auto_probe_hours`/`auto_apply` 不会触发核心重载。

### 13.4 `POST /api/v1/dns/probe`（`authMutate`）

```json
// 请求（可省略 upstreams，默认测当前已配置上游 + 全部 39 个内置预设，不含本机回环 stock）
{ "domain": "", "upstreams": [{ "id": "alidns-doh", "address": "https://223.5.5.5/dns-query", "role": "domestic" }] }

// 响应
{
  "results": [
    {
      "id": "alidns-doh",
      "name": "阿里 DNS (DoH)",
      "address": "https://223.5.5.5/dns-query",
      "role": "domestic",
      "protocol": "doh",
      "group": "domestic_encrypted",
      "ok": true,
      "rtt_ms": 21,
      "cold_ms": 68,
      "rcode": 0,
      "answers": ["110.242.68.66"],
      "via_proxy": false,
      "skipped": false
    }
  ],
  "recommended_domestic": ["alidns-doh", "dnspod-doh"],
  "recommended_domestic_udp": ["volc-udp", "alidns-udp"],
  "recommended_overseas": ["cf-doh", "google-doh"],
  "proxy_ready": true
}
```

并发上限 **10**，单候选预算 **3.5 秒**（含连接预热 `cold_ms` 与热态复测 `rtt_ms`）；国内上游默认测 `www.baidu.com`，海外默认测 `www.cloudflare.com`（代理未就绪时自动标记 `skipped: true`，绝不直连测试海外 DoH/DoT）。

### 13.5 `POST /api/v1/dns/cache/clear`（`authMutate`）

清空 `:1054` 纯内存 LRU，返回 `{"ok":true,"cleared":N}`。缓存与统计**零闪存写入**。

### 13.6 `meow-rs`（`:1053`）联动

`PATCH` 成功后，若代理核心运行中，会重建 Clash YAML：

* `default-nameserver` / `proxy-server-nameserver`：**全部为 IP 字面量**（至少含原厂 `StockDNS`，可附加国内上游中的明文 IP），绝不出现域名或 `#PROXY`（避免解析器自锁）。
* `nameserver`：已启用的国内上游（去重）+ 原厂兜底（`stock_fallback`）。
* `anti_pollution == true` 且有订阅时：输出 `fallback:`（海外加密上游 `?proxy=PROXY` 经代理出口）与 `fallback-filter:`（`geoip: false`——BE5100 无 `Country.mmdb`；`ipcidr` 含 `0.0.0.0/8`、`127.0.0.0/8`、`240.0.0.0/4`；`domain` 以 `+.` 全子域名通配覆盖内置海外域名与用户强制代理域名）。

---

## 14. `/api/core/*` 同源反代（嵌入 zashboard / 手机首页切节点）

### 14.1 契约

| 项 | 规则 |
|---|---|
| 前缀 | `/api/core/*` → 剥离后转发到 `http://127.0.0.1:9090/*` |
| 鉴权 | **必须**有有效 session Cookie（`401 unauthorized` 否则） |
| 注入 | 后端自动加 `Authorization: Bearer <core api_secret>`；**剥离**浏览器 Cookie |
| WebSocket | 支持 Upgrade；**强制 `Origin` 同源**，否则 `403 origin_invalid` |
| 流式 | 立即 flush（`FlushInterval: -1`），适配 `/traffic`、`/logs`、`/connections` |
| 上游不可达 | `502 {"error":"core_unreachable"}` |

### 14.2 手机首页直接切换节点/分组（示例）

```js
// 列出所有代理与分组
const proxies = await fetch("/api/core/proxies").then(r => r.json());

// 把 PROXY 分组切到「香港 01」（Clash 兼容语义）
await fetch("/api/core/proxies/PROXY", {
  method: "PUT",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ name: "香港 01" })
});

// 测延迟
const delay = await fetch("/api/core/proxies/" + encodeURIComponent("香港 01") + "/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204").then(r => r.json());

// 实时流量流（SSE 风格换行 JSON）
const es = new EventSource("/api/core/traffic");
es.onmessage = (e) => console.log(JSON.parse(e.data)); // {up, down}
```

> **字段差异必须容忍**：`meow-rs` 相对 `mihomo` 有字段瘦身（`/proxies` 缺 `id`/`dialer-proxy`/`smux` 等；`/providers/proxies` 只保留 `name`/`type`/`alive`/`history`/`udp`/`provider-name`；`tun.stack` 大小写不同）。前端**不得假设两核字段等价**；缺失字段按 `undefined` 处理。
>
> `GET /api/core/version` 可用于显示核心版本；`GET /api/core/configs` 可用于读取 `tun.stack` 等运行态。

---

## 15. AI 调试与 Streamable HTTP MCP

> 目标：为局域网内的 AI 助手（原生 Streamable HTTP MCP 客户端）与 `ZTEPlus-Tool ctl` / `mcp` 提供受控、可审计的路由器诊断与调优能力。管理密码、会话、AI/HA 令牌、自身升级与 `.cpk` 插件二进制**永久排除**在 AI 接口之外。

### 15.1 管理端点（仅管理员 Session + CSRF，绝不接受 AI Bearer）

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/v1/ai` | `GET` | 返回 `AIStatus`：`enabled`、`allow_write`、`allow_stock_tuning`（固件凭证失效时自动为 `false`）、`configured`、`masked_token`、`endpoint_path`（固定 `"/api/v1/mcp"`）、工具计数（`tool_count: 38`、`read_tools: 21`、`write_tools: 17`、`stock_tools: 6`、`enabled_tool_count`/`enabled_read_tools`/`enabled_write_tools`）、`disabled_tools`、有序 38 工具完整目录 `tools`（每项含 `name`/`category`/`label`/`description`/`write`/`stock_tuning`/`enabled`）、`stock_tuning`（解锁凭证状态、运行时能力探测、待确认事务 `pending`、基线计数与最近日志），以及内存调用统计与审计环。 |
| `/api/v1/ai` | `PATCH` | 部分更新 `{"enabled": true, "allow_write": false, "allow_stock_tuning": false, "disabled_tools": ["net_capture"]}`；开启 `allow_stock_tuning: true` 时必须满足 `allow_write == true` 且 `/Plugin/zteplus/config/stock-tuning-attestation.json` 与当前固件版本匹配，否则返回 `400 ai_update_failed`；关闭 `allow_stock_tuning: false` 永远立即生效（一键紧急熔断）。`disabled_tools` 按 38 工具白名单校验、去重与排序。 |
| `/api/v1/ai/token` | `POST` | 生成或轮换独立 AI Bearer 令牌；明文 `token` 字段**仅本次响应返回一次**，随后所有 `GET` 仅返回 `masked_token`。 |
| `/api/v1/ai/token` | `DELETE` | 吊销令牌并同步关闭 AI / MCP 入口（同时重置 `allow_stock_tuning: false`），返回最新 `AIStatus`。 |
| `/api/v1/ai/stock-tuning` | `GET` | 返回 `stocktune.Status`（当前固件解锁凭证校验结果、能力探测、待确认自动回滚事务 `pending`、已记录基线数与变更日志）。 |
| `/api/v1/ai/stock-tuning/confirm` | `POST` | 确认保留当前待确认的 Level-3 原厂底层调优事务（可选 `{"transaction_id": "..."}`），取消回滚定时器并将内存态 CSP 变更 `sendcmd 1 DB save` 落盘、写入首次出厂基线至 `stock-tuning-journal.json`。 |
| `/api/v1/ai/stock-tuning/cancel` | `POST` | 立即撤回当前待确认的 Level-3 事务并还原至操作前原厂状态（零闪存持久化）。 |
| `/api/v1/ai/stock-tuning/rollback-all` | `POST` | 按 `stock-tuning-journal.json` 记录的首次出厂基线一键还原全部底层调优参数（涉及 Wi-Fi 时自动触发对应射频重载与 `DB save`）。 |

### 15.2 Streamable HTTP MCP 端点（`/api/v1/mcp`）

* **鉴权与安全**：必须携带 `Authorization: Bearer <AI token>`（禁止 query string `?token=`，否则 `401`）；未启用或未配置令牌返回 `403 ai_disabled`；若携带 `Origin` 头则强制同源校验（防浏览器 DNS rebinding，CLI/IDE 客户端省略 `Origin` 直接通过）。
* **与升级只读试用联动**：在 `update_pending == true` 期间，允许初始化、只读工具与 `DELETE /api/v1/mcp` 会话清理；所有写工具由 `PreWriteCheck` 拦截并返回 **`HTTP 423 update_pending_readonly`**。
* **38 个路由器工具目录（三级权限）**（`category`: `system` | `network` | `dns_adblock` | `proxy` | `devices_config` | `stock_tuning`）：
  * **Level 1 · 21 个只读诊断与遥测工具**：原 18 个只读诊断工具（`router_status`、`router_doctor`、`router_logs`、`router_iptables_stats`、`traffic_stats`、`net_capture`、`net_probe`、`dns_status`、`dns_probe`、`dns_logs`、`adblock_status`、`adblock_lookup`、`proxy_status`、`proxy_connections`、`proxy_core_config`、`devices_list`、`config_export`、`config_backups_list`）+ **3 个零风险原厂只读遥测工具**：`stock_wifi_status`（2.4G/5G 信道、频宽、功率、合法信道集、MLO 与终端速率/RSSI）、`stock_hardware_perf`（conntrack、FFE 硬件转发统计、`NET_RX` 软中断分布、SoC/Wi-Fi 三热敏温度与 MTD 坏块）、`stock_csp_inspect`（严格白名单原厂表只读检查与字段级自动脱敏）。
  * **Level 2 · 11 个标准控制面写工具**（仅 `allow_write == true` 且未禁用时启用）：`dns_update`、`adblock_control`、`proxy_mode_set`、`proxy_outlet_set`、`proxy_sites_update`、`proxy_rulesets_manage`、`proxy_feeds_manage`、`device_update`、`utilities_manage`、`config_backup`、`config_push`（默认 `dry_run: true` + `auto_backup: true` fail-closed + 失败自动热回滚）。
  * **Level 3 · 6 个受控原厂底层调优工具**（默认锁定；须 `allow_write == true && allow_stock_tuning == true && attestation.valid == true` 方出现在 `tools/list` 并允许调用；全部默认 `dry_run: true`，写操作走单事务两阶段就绪感知自动回滚）：`stock_runtime_tune`、`stock_wifi_tune`、`stock_dhcp_leases`、`stock_port_forward`、`stock_system_prefs`、`stock_tuning_control`（`status`/`confirm`/`cancel`/`rollback_all`）。
* **6 个工具箱本地 MCP 工具**（经 `zteplus-tool mcp` Stdio 桥接提供，不暴露在路由器 HTTP 端口）：`companion_backups_list`、`companion_inspect`、`companion_backup_stock`、`companion_install`、`companion_restore_stock`、`companion_rollback_stock_tuning`（即使 `:9099` 失联也可通过 SSH 救援还原全部底层调优）。
* **3 个只读资源（Resources）**：`zteplus://status`（实时状态快照）、`zteplus://config`（脱敏配置快照）、`zteplus://guide`（多机型硬件红线、排障与 Level-3 底层调优安全指南）。
* **3 个提示词模板（Prompts）**：`diagnose-site`（单站故障定位）、`optimize-network`（全局/延迟/去广告/游戏/流媒体调优）、`migrate-rules`（Loon / Clash / Surge / Shadowrocket 规则迁移）。

---

## 16. 前端联调清单

1. `--dev-mock` 启动后：`/` 能完成「登录 → 首页 → 模式切换 → 暂停去广告 → 设备改角色 → 插件配置保存」全链路。
2. 所有变更请求带 `X-CSRF-Token`；缺失时后端返回 `403`，前端应提示重新登录。
3. SSE 断开后 5 秒内自动回落到 `/api/v1/status` 轮询，恢复后重新订阅。
4. `/panel/` 在 `--panel-dir` 存在时可打开；不存在时隐藏入口。
5. 插件表单**完全由 `ui-schema.json` 驱动**（不得为某个插件硬编码字段）。
6. 安全模式下首页显示红色横幅，仅允许「退出安全模式」与「直连旁路」；升级试用期（`update_pending == true`）下所有非白名单变更请求处理 `423 update_pending_readonly`。
7. 所有「估算」数据（per-device 速率）带标注；「仅 IPv4 透明代理」常驻显示。
8. 移动端 375×667 无横向滚动；深色/浅色主题；离线可用（断网刷新仍能打开）。
9. 整包 gzip ≤ 250 KiB；无任何外部域名请求（DevTools Network 自查）。
10. 构建产物只落在 `src/zteplus/web/dist/`，`go build` 后 `/` 即为新界面。
11. 「DNS 优选」支持 39 预设筛选测速、定时自动巡检与内网域名覆写（最多 256 条）；仅改 `hosts` 不触发核心重载。
12. 「系统状态」页顶部四张卡片保持即时渲染（零 Suspense 闪烁）；`status.clock.suspect == true` 时显示告警条与「立即同步时钟」直达操作。
13. 诊断包（`zteplus-diag-*.json`）由 `Blob` 下载，全程内存生成、零闪存写入；内容已通过 canary 断言证明不含任何口令/令牌/订阅/节点名/MAC/客户端 IP/内网域名/查询日志。

---

## 17. 版本兼容与 v1.0.0 接口汇总

| 项 | 值 |
|---|---|
| 后端版本 | `1.0.0` |
| API 版本 | `v1`（路径前缀 `/api/v1`） |
| 固件基线 | `V1.0.0.4B8.8000+` |
| 核心 | `meow-rs`（默认）/ `mihomo-lite`（备选） |
| 配置扩展 | `update.*`（`online_enabled`/`auto_check`/`manifest_url`）、`core.{china_ip,china_domain,gfw}_*`、`core.custom_rule_sets`、`auth.{ha_token_disabled,onboarding_*,session_epoch}`、`dns.*`（含 `hosts`、`auto_probe_hours`、`auto_apply`）、`adblock.{auto_refresh,refresh_hours}`、`sidestore.enabled`、`ai.*` |
| 破坏性变更 | 需同时提升 `api_version` 并更新本文件 |

以下为 `v1.0.0` 在 `API v1` 下的核心新增与变更端点汇总（除 `/api/v1/mcp` 与 `/api/v1/ha/{state,action}` 外均需管理员 Session，变更类需 `X-CSRF-Token`）：

| 端点 | 方法 | 说明 |
|---|---|---|
| 全局中间件（`/api/*`） | — | 新增集中式升级试用只读保护：待确认期间非白名单变更返回 **`HTTP 423 update_pending_readonly`**。 |
| `/api/v1/auth/logout-all` | `POST` | 递增 `session_epoch` 并清空内存会话，立即吊销全部设备的长效与临时登录态；`setup`/`login` 支持 `remember`（`session`/`7d`/`30d`/`persistent`）。 |
| `/api/v1/devices` | `PATCH` | 批量标记设备 `smart_home` / `known`（1..512 台）。 |
| `/api/v1/proxy/mode` | `POST` | 解耦独立 DNS / 去广告 / 内网 Hosts：在 `bypass` / `explicit` 模式下按需自动维持 `ZTEPLUS_DNS_REDIR → :1054`（`dns_capture_active`、`preferred_mode`）。 |
| `/api/v1/proxy/{speedtest,chains,nodes}` & `/api/v1/proxy/config/reset` | `GET` / `POST` | 双源下载测速、4 槽双跳代理链、节点地区/禁用/来源偏好管理，以及从自定义 YAML 一键恢复内置托管模板热重载。 |
| `/api/v1/adblock` & `/api/v1/adblock/{enable,disable}` | `PATCH` / `POST` | 运行期独立启停去广告过滤并重算数据面；`/adblock/pause` 支持 `1..1440` 分钟。 |
| `/api/v1/feeds/{kind}` | `GET` / `POST` | 去广告扩展至 **16 槽位（`adblock`..`adblock16`）、17 预设、3 组合包、800,000 域名零指针压缩引擎**与全局自动刷新；新增 `install`、`install_batch`、`refresh_all`、`undo`、`lookup`、`settings`/`interval`。 |
| `/api/v1/plugins/{preview,{id}/update}` | `POST` | `.cpk` 插件安装/升级预览与原子原地升级（保留兼容配置、禁止降级未签名；插件内存帽默认 `32 MiB`，上限 `64 MiB`）。 |
| `/api/v1/system/ha-token`（别名 `/api/v1/ha/token`） | `GET` / `POST` / `DELETE` | Home Assistant Bearer 令牌脱敏查询、一次性轮换生成与永久停用。 |
| `/api/v1/ipv6/{id}`（别名 `/api/v1/network/ipv6/{id}`） | `PATCH` | 原地更新 IPv6 后缀放行规则并立即生效。 |
| `/api/v1/sidestore` | `GET` / `PATCH` | 启停与监控 `10.7.0.1` 局域网回环反射器（`sidestore` TUN，不改全局 `ip_forward`）。 |
| `/api/v1/system/backup` | `POST` | 可选口令便携配置 `export` / `preview` / `restore`（留空明文 `ZTEP0` 或任意长度口令加密 `ZTEP1`，覆盖代理/DNS/去广告/设备/WOL/IPv6/SideStore，含掉电事务日志）。 |
| `/api/v1/system/snapshots*` | `GET` / `POST` / `DELETE` | 路由器内置配置快照（5 槽位 / 512 KiB 预算、`/pin` 锁定 `baseline`、差异预览、自动建 `auto-before-restore` 保护快照的热恢复与 `.zteplus` 下载）。 |
| `/api/v1/system/update*` | `GET` / `PATCH` / `POST` / `DELETE` | 单文件内嵌 **80B `ZTEPSIG1` Ed25519 签名尾标**验证、**1× 零拷贝硬链接**备份/回退、**35 秒** `HTTP 423` 只读试用与自动确认（`init.sh` 30 秒早退自动回退），`PATCH` 支持 `online_enabled`/`auto_check`/`manifest_url`。 |
| `/api/v1/rules/{china-ip,china-domain,gfw}` & `/api/v1/rules/custom{,/{id}}` | `GET` / `POST` / `PATCH` / `DELETE` | 核心 3 套 `.mrs`（4 MiB 上限、三镜像一键热更新与定时自动更新）+ 最多 16 套自定义/场景 `.mrs`（8 套精选预设与独立出口路由）。 |
| `/api/v1/dns` & `/api/v1/dns/probe` | `GET` / `PATCH` / `POST` | 扩展至 `MaxDNSUpstreams=12`、`MaxDNSHosts=256`、`CacheSize [256..8192]`、**39 实测预设**、`auto_probe_hours`/`auto_apply` 定时巡检优选与迟滞自动切换；测速并发 10、预热+复测、国内支持 `:53` UDP、海外严格 DoH/DoT（`?proxy=PROXY` + `+.` 通配）。 |
| `/api/v1/ai{,/token,/stock-tuning*}` & `/api/v1/mcp` | `GET` / `PATCH` / `POST` / `DELETE` | AI / Streamable HTTP MCP 三级权限管控（38 路由器工具：21 只读含原厂 Wi-Fi/FFE/CSP 遥测 + 11 标准写 + 6 默认锁定的 Level-3 原厂底层调优工具，含固件绑定凭证门禁、两阶段就绪感知自动回滚与一键全量还原；工具箱 `zteplus-tool mcp` 另附 6 个本地工具含 SSH 救援回滚）。 |

> 本文件与 `src/zteplus/internal/server/*.go` 中的路由表一一对应；新增端点必须同步更新本文件。
