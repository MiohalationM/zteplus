# ZTEPlus HTTP API 契约（`API v1`）

> **文档状态**：持续维护中。本文件是 [`web/`](../../web/README.md) 前端与后端之间**唯一的接口契约**。
> 后端实现：`src/zteplus/internal/server/`（路由与处理器）、`internal/model/`（响应结构体，JSON tag 即契约）。
> 当前发行版本见 [`docs/versions/README.md`](../versions/README.md)；API 版本：`v1`；支持机型与固件族见 [`docs/COMPATIBILITY.md`](../COMPATIBILITY.md)。
>
> **纯净合规边界**：公开基线仅覆盖全屋加密 DNS（DoT/DoH）、本地隐私/恶意/追踪域名通用过滤、内网 Hosts、按设备策略、家庭实用工具、快照/备份、验签自升级、三级 AI MCP 与原厂底层联合调优，**不包含任何第三方转发核心、规则分流订阅或节点管理接口**。
>
> 所有示例中的 MAC 均为文档保留地址（`02:..`，本地管理位），IP 使用 `192.168.5.0/24` 文档网段，不含任何真实设备数据。

---

## 0. 快速开始（前端开发者）

```bash
cd src/zteplus
go run -tags devmock . --dev-mock --listen 127.0.0.1:9099
```

* `--dev-mock` 初始密码：**`zteplus-dev-mock`**（仅本地模拟模式）。
* 前端产物输出目录：**`src/zteplus/web/dist/`**，通过 `//go:embed all:dist` 嵌入单二进制。
* 体积与离线预算：gzip 后整包 `≤ 250 KiB`，单个 JS chunk `≤ 100 KiB`，零外链脚本/字体/图标。
* 移动优先：目标视口 `375×667` 起，`viewport-fit=cover`，简体中文为默认语言。

---

## 1. 鉴权（Auth）

| 要素 | 规则 |
|---|---|
| 口令存储 | `PBKDF2-HMAC-SHA256`，`210000` 次迭代，16 字节随机盐，32 字节派生密钥 |
| 口令最小长度 | 8 字符 |
| 会话 Cookie | `zteplus_session`（`HttpOnly`，`SameSite=Strict`，`Path=/`）；支持 `remember` = `session`（12h）\| `7d` \| `30d` \| `persistent`（365 天滑动） |
| CSRF | 所有非 GET/HEAD 请求必须带 `X-CSRF-Token` 头 |
| 登录限流 | 每 IP 默认 60 秒内 5 次失败 → 锁定 300 秒（`429` + `Retry-After`） |
| Origin 校验 | 变更类请求若带 `Origin` 必须与 `Host` 同源 |
| 暴露面 | 仅监听 LAN；`/api/v1/ha/*` 与 `/api/v1/mcp` 分别使用独立 Bearer 令牌 |

### 1.1 统一错误结构与状态码

```json
{ "error": "machine_readable_code", "message": "人类可读说明" }
```

* `400`：`invalid_json`、`weak_password`、`invalid_remember`、`invalid_device`、`invalid_domain`、`invalid_config`、`invalid_wol`、`invalid_ipv6_rule`、`invalid_sidestore`、`invalid_minutes`、`invalid_range`、`invalid_action`、`invalid_upload`、`invalid_package`、`missing_package`、`invalid_signature`、`invalid_dns`、`invalid_ai_patch`、`ai_update_failed`、`backup_failed`、`feed_failed`、`update_failed`
* `401`：`unauthorized`、`invalid_credentials`
* `403`：`csrf_invalid`、`origin_invalid`、`ai_disabled`
* `404`：`not_found`、`no_config`
* `405`：`method_not_allowed`
* `409`：`already_initialised`、`setup_required`、`config_rejected`、`install_rejected`、`exit_safe_mode_failed`、`update_rejected`、`backup_busy`、`feed_busy`、`sidestore_failed`、`adblock_enable_failed`、`adblock_disable_failed`
* `423`：`update_pending_readonly`（自升级 35 秒只读试用期内拒绝非白名单变更请求与 MCP 写工具，仅放行读请求、`auth/{login,logout}` 与 `system/update/{confirm,rollback}`）
* `429`：`rate_limited`（附 `Retry-After`）
* `502`：`delivery_failed`、`wake_failed`

### 1.2 认证端点

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/v1/auth/state` | `GET` | 无需登录，返回 `setup_required`、`authenticated`、`csrf_token`、`remember`、`persistent`、`version`、`model` |
| `/api/v1/auth/setup` | `POST` | 首次设置管理口令（`{ "password": "...", "remember": "session" }`），返回 `201` 与 Cookie |
| `/api/v1/auth/login` | `POST` | 登录（`{ "password": "...", "remember": "7d" }`），下发 Cookie 与 `csrf_token` |
| `/api/v1/auth/session` | `GET` | 需登录，刷新页面后重新获取会话详情与 `csrf_token` |
| `/api/v1/auth/logout` | `POST` | 需登录 + CSRF，注销当前会话 |
| `/api/v1/auth/logout-all` | `POST` | 需登录 + CSRF，递增 `session_epoch` 并清空全部会话 |
| `/api/v1/auth/password` | `POST` | 需登录 + CSRF，修改口令（`current_password`、`new_password`），吊销其他会话 |

---

## 2. 状态与实时遥测

* **`GET /api/v1/status`**（需登录，SSE 不可用时建议 5s 轮询）：返回 `time`、`version`、`build`、`uptime_seconds`、`safe_mode`、`update_pending`、`dns_capture_active`、`ipv6_stock_direct`、`model`、`kernel`、`recovery`、`wan`（`iface`/`rx_bps`/`tx_bps`/`daily_*`/`upload_download_ratio`/`pcdn_alert`/`conntrack_entries`）、`adblock`（`smart_running`/`real_running`/`capture_active`/`enabled`/`paused`/`block_mode`/`anti_dot`/`blocked_today`/`allowed_today`/`blocklist_domains`/`lists`）、`devices`、`storage`（`plugin_free_bytes`/`plugin_floor_bytes` 等）、`stewards`、`alerts`、`onboarding`、`clock`（`suspect` 指示是否停留在 1970）。
* **`GET /api/v1/telemetry/stream`**：SSE，`Content-Type: text/event-stream`，每 2 秒推送 `sample` 事件（另含 20 秒 `ping` 保活）。
* **`GET /api/v1/telemetry/history?range=1h|6h|24h|all`**：1 分钟桶历史字节曲线（最多 1,440 点）。
* **`GET /api/v1/telemetry/live?limit=60`**：最近 `1..120` 个实时采样点。
* **`GET /api/v1/traffic/devices?days=1..30`**：按 MAC 跨 Wi-Fi 重连累计的设备上下行流量（本地滚动保留 30 天，含 `upload_ratio`、`pcdn_suspect`、`possible_local_transfer`、`traffic_scope`、`wan_total_rx_bytes`/`wan_total_tx_bytes`、`last_exported_at` 与 7 天导出提醒 `export_overdue`；链路层来源 `"wifi"`/`"port"`/`"mixed"` 标注 `traffic_scope="lan_and_wan"`，当 `wan_total_tx_bytes > 0` 且设备发送量超 `1.2×` WAN 发送总量时标记 `possible_local_transfer=true`，且仅在 WAN 遥测无缺口地连续覆盖请求自然日窗口全部 15 分钟桶且低于阈值时清除 `pcdn_suspect`，避免把 NAS 局域网传输误判为 PCDN）。
* **`GET | POST /api/v1/traffic/devices/export?days=1..30&format=csv|json`**：导出按设备累计流量报表（CSV 带 UTF-8 BOM 与公式注入转义；JSON 附按日明细 `daily`）；`GET` 为只读下载，`POST`（需 CSRF）同步更新 `last_exported_at` 并重置 7 天提醒。
* **`POST /api/v1/traffic/wan-breakdown`**（需 CSRF，body `{"enabled":true|false}`）：开关「外网流量拆分」。开启时写内存态 `nf_conntrack_acct=1` 并每 5 秒采样 `/proc/net/nf_conntrack`，按 5-tuple 增量统计各设备外网字节（估算级，累计为 `wan_rx_bytes`/`wan_tx_bytes`，内网 ≈ 设备总量 − 外网）；关闭恢复 `nf_conntrack_acct=0` 并停止采样。内核不支持时返回 409 `wan_breakdown_unsupported`；开关状态持久化在 `config.traffic.wan_breakdown`（默认 `false`），`GET /api/v1/traffic/devices` 返回 `wan_breakdown{enabled,supported,source,active_flows}`，CSV 末尾追加外网下载/上传两列。

---

### 2.1 插件 Beta 与时间线

`GET /api/v1/system/info` 的 `features.rpkg_plugins` 和 `features.timeline` 表示接口存在，`cpk_plugins` 为 `false`。`limits.plugin_install_floor_bytes` 是安装预留，至少 5 MiB，并全局严守 `/Plugin ≥ 2.50 MiB` 底线。`GET /api/v1/rpkg` 的 `available`、`reason`、`quarantined` 与 `items` 描述当前宿主与已安装插件状态（安装、配置、启停与卸载均为宿主内热加载，不重启路由器或面板）。

| 方法 | 路径 | 用途 |
|---|---|---|
| GET | `/api/v1/rpkg`、`GET /api/v1/rpkg/placements` | 列出已安装插件清单（含 `cpu_affinity`、网络接入状态、回退可用性）与 Web UI 挂载入口 |
| POST | `/api/v1/rpkg/inspect`、`POST /api/v1/rpkg/install` | 单副本流式上传并预览/安装 `.rpkg` 包（公钥可选，支持未签名本地包） |
| POST | `/api/v1/rpkg/script` | 完整版在线创建或更新 Shell 脚本服务插件（`run.sh` / 可选 `stop.sh` / 配置文件 / `memory_mb` / `cpu_affinity`） |
| GET / PUT | `/api/v1/rpkg/{id}/config` | 按需读取 `ConfigBundle`（`config_files` 与内联脚本）或保存表单值、配置文件、网络接入、自启与 `mcp_enabled` |
| GET / PUT / DELETE | `/api/v1/rpkg/{id}/icon` | 读取（`sandbox` CSP 安全头）、上传（PNG/WebP/JPG/SVG ≤ 64 KiB）或重置自定义插件图标 |
| POST | `/api/v1/rpkg/check-updates` | 只读单飞并发检查已安装插件更新（不自动安装，并发返回 `409`） |
| GET / POST / PUT | `/api/v1/rpkg/usb`、`/api/v1/rpkg/usb/{bind,eject,unbind}`、`PUT /api/v1/rpkg/{id}/storage`、`PUT /api/v1/rpkg/usb/logs` | USB 外置存储（Beta）查询、绑定/安全弹出/解绑、闪存↔U 盘双向迁移与增量日志归档 |
| POST | `/api/v1/rpkg/{id}/{action}` | 支持 `start`、`stop`、`restart`、`rollback`、`remove`；自定义动作走 `/api/v1/rpkg/{id}/action/{action}`，实时日志走 `GET /api/v1/rpkg/{id}/logs`，反代/静态页走 `ANY /api/v1/rpkg-ui/{id}/{rest...}`，社区市场走 `POST /api/v1/rpkg/market`（详见[插件管理接口](../PLUGIN-BETA.md#5-管理接口概览)） |
| GET | `/api/v1/timeline` | 按新到旧分页，`limit` 默认 50，范围 1–100。`cursor` 必须使用服务端返回的值，跨启动或记录淘汰时按缺口处理 |
| GET | `/api/v1/timeline/export` | 无参数下载本次运行的脱敏记录，见[时间线约束](CONSOLE-AND-TIMELINE.md) |

`status.cpu` 报告 `online`、`host_allowed` 和 Go 的 `max_procs`。每个正在运行的插件另有 `main_cpus_allowed` 和可选的 `worker_cpus_allowed`。缺测字段省略。本机多文件授权与临时运行目录查询只通过维护套接字提供。MCP 的 `router_status` 可选 `include_plugins=true`，仅返回权限、程序与资源等预设字段。

MCP 的 `router_logs` 可单独指定 `source="timeline"`（另支持 `kernel`、`boot` 与 `level="warn_error"`、`since_minutes` 筛选）。`lines` 为本页扫描数量，最多 50。`contains` 仅筛选操作和结果。`scanned` 包含未匹配项，`next_cursor` 可作为下一页 `cursor`。`all` 仍沿用原有输出。只读工具不返回配置、原始归档或授权信息，详见[离线回放与分页](CONSOLE-AND-TIMELINE.md#在电脑上回放与比对)。

## 3. 设备策略（`device-policy`）

* **`GET /api/v1/devices`**：返回在线/离线设备快照（`mac`、`ip`、`hostname`、`alias`、`stock_alias`、`role`、`adblock_bypass`、`online`、`last_seen`、`vendor`、`interface`、`connection_type`、`port_label`、`wifi_band`、`mesh_parent`、`mesh_parent_mac`、`uu_coexist`、`conn_count`、`ipv6`、`ipv6_addrs`、`rx_bps`/`tx_bps`/`rate_source`、`link_mbps`、`signal_dbm`、`smart_home`、`internet_paused`）以及 `stock_web_ready`（是否已保存本地原厂 `:80` 后台密码）。
  * `role`：`adblock_only`（通用域名过滤 · 真实 IP 直连，走 `:1054` 绝不经过转发，保留原厂 FFE/NPU）或 `direct_clean`（纯净直连 · UU 共存，跳过 DNS 过滤）。
  * `rate_source` 数据来源：`"wifi"`（MTK `iw` / 高通 `apstats` + `wlanconfig` 驱动计数）、`"port"`（已实证校验的交换芯片端口计数，含 `SR7420` 与 `SR7410`）、`"laninfo"`（`DeviceLinkMeta` 增量回退，5s–180s 采样与 95s 序号感知保持窗），空串 `""` 表示 conntrack 估算（聚合 `ip`、`ipv6` 与去重全局/ULA `ipv6_addrs`）。
* **`POST /api/v1/devices/sync-stock-aliases`**（需 CSRF）：刷新原厂 `AccessDev` / `LaninfoDev` 表，使用原厂已设置的非空设备备注直接覆盖 ZTEPlus 对应设备的 `alias`（原厂未命名的设备保持不变）。
* **`PATCH /api/v1/devices/{mac}`**（需 CSRF）：更新 `alias`（可选 `sync_stock: true`，在本地保存成功后尽最大努力通过已验证的原厂 `:80` 凭据同步回原厂，响应附 `stock_sync_ok` / `stock_sync_error`，同步失败不回滚本地保存）、`role`、`adblock_bypass`、`smart_home`、`internet_paused`、`pause_minutes`、`known`、`uu_coexist`（禁止暂停发起请求的当前设备 IP）。
* **`PATCH /api/v1/devices`**（需 CSRF）：批量标记 `smart_home` / `known`（`macs` 1..512 项）。

---

## 4. 加密 DNS（DoT/DoH）、通用域名过滤与内网 Hosts

### 4.1 轻量 DNS 优选（`/api/v1/dns`）

```go
type DNSUpstream struct {
  ID      string `json:"id"`      // [a-z0-9_-]，唯一
  Name    string `json:"name"`    // ≤ 48 runes
  Address string `json:"address"` // "stock" | https:// DoH | tls:// DoT | ip:port
  Role    string `json:"role"`    // domestic | global
  Enabled bool   `json:"enabled"`
}

type DNSConfig struct {
  Strategy       string        `json:"strategy"`                 // fastest(默认) | race | failover
  Upstreams      []DNSUpstream `json:"upstreams"`                // 最多 12 个
  StockFallback  bool          `json:"stock_fallback"`           // 默认 true
  CacheEnabled   bool          `json:"cache_enabled"`            // 默认 true
  CacheSize      int           `json:"cache_size"`               // 默认 2048（随档位上限 4096..32768）
  MinTTL         int           `json:"min_ttl"`                  // 默认 30 [0..300]
  MaxTTL         int           `json:"max_ttl"`                  // 默认 600 [30..86400]
  AntiDot        bool          `json:"anti_dot"`                 // 阻断局域网绕过路由器的公网 TCP/853 DoT
  Hosts          []DNSHost     `json:"hosts,omitempty"`          // 内网域名覆写，最多 256 条
  AutoProbeHours int           `json:"auto_probe_hours,omitempty"` // 0=关闭，或 1..168 小时定时测速
  AutoApply      bool          `json:"auto_apply,omitempty"`     // 迟滞防抖自动应用
}
```

* **`GET /api/v1/dns`**：返回当前 `config`、`presets`（内置公共 DoH/DoT 与 UDP 上游预设）、`upstreams_health`、`cache` 命中统计、`effective_stock`、`running`、`dns_capture_active` 与自动巡检状态。
* **`PATCH /api/v1/dns`**（需 CSRF）：事务性局部更新配置并热更新运行态（状态仅落 `tmpfs`，失败自动回滚）。
* **`POST /api/v1/dns/probe`**（需 CSRF）：并发上限 10、单候选 3.5 秒预算测速，返回 `results` 与推荐组合。
* **`POST /api/v1/dns/cache/clear`**（需 CSRF）：清空纯内存 LRU 缓存，零闪存写入。
* **内网 Hosts（`dns.hosts`）**：匹配域名在过滤和上游转发前就地返回真实 LAN IP（对另一地址族与 `HTTPS(65)` 返回 NODATA，避免 Hairpin 泄露）。

### 4.2 通用隐私/恶意/追踪域名过滤（`/api/v1/adblock*` & `/api/v1/feeds/adblock`）

* **零指针紧凑引擎（`dnsguard`）**：反向标签前端编码紧凑结构，按硬件档位动态分配容量（`compact` 250k / `standard` 800k / `pro` 1.5M / `ultra` 2M），支持 **16 个槽位**、**17 套内置公开过滤预设**与 **3 套一键组合包**（`minimal` / `balanced` / `strong`），每槽独立 gzip 落盘。
* **`GET / PATCH /api/v1/adblock`**、`POST /api/v1/adblock/enable`、`POST /api/v1/adblock/disable`：查询与即时启停过滤总开关。
* **`POST /api/v1/adblock/pause`**（`{ "minutes": 5 }`，`1..1440`）与 **`POST /api/v1/adblock/resume`**：临时暂停与恢复。
* `GET /api/v1/adblock/logs` 读取内存日志。`limit` 默认 100，最多 500，可按 `action` 和单个 `device`（设备 MAC 地址）筛选。仅当查询前后两轮发现均有唯一且相同的 IP 与设备归属时，控制台才得到 `device_mac`。设备筛选还返回当时的 `policy`，包括过滤动作、原因和可用的列表版本。多源合并不推断命中某一槽。设备详情从最近 500 条中展示最新的 20 条。换租、发现中断或尚未确认时不按当前 IP 回填。`DELETE /api/v1/adblock/logs` 只接受无参数的全局清空，带筛选条件返回 400。
* `GET /api/v1/adblock/top` 按累计次数返回拦截最多的域名（`domain`、`count`、`last`），`limit` 默认且最多 50。计数仅存于内存，自启动或上次清空日志起算，最多跟踪 256 个域名，超出后淘汰次数最少的域名。
* **`GET /api/v1/adblock/manual`** 查询手动名单。向 `/api/v1/adblock/whitelist` 或 `/api/v1/adblock/blacklist` 发送 `POST` 时，支持原有的 `{"domain":"one.example"}` 和批量 `{"domains":["one.example","two.example"]}`。两字段可合用，请求体最多 64 KiB。域名统一规范化、去重后整批提交，任一无效域名会取消本次修改。加入一侧时会移除另一侧的同名规则。`DELETE` 仍使用路径后缀 `/{domain}` 删除单条规则。
* MCP 的 `adblock_control` 使用相同的名单校验和提交逻辑。`config_push` 的预览会列出跨名单移动造成的增删，同一个规范化域名同时出现在请求中的两份名单时，预览返回 `valid: false`，执行请求也会被拒绝。
* **`GET / POST /api/v1/feeds/adblock`**（需 CSRF，并发返回 `409 feed_busy`）：支持 `action`：`preview` / `apply` / `install` / `install_batch` / `refresh` / `refresh_all` / `settings`（全局自动刷新计划 `auto_refresh`/`hours`）/ `undo` / `lookup` / `enable` / `disable` / `remove`。

---

## 5. 通知、安全、厂商共存与存储

* **通知中心**：`GET / PATCH /api/v1/notifications`、`POST /api/v1/notifications/test`（支持 `pushplus`、`serverchan`、`wecom`、`bark`、`telegram`、`webhook`，所有密钥与 `target` 永远脱敏；事件：`pcdn_ratio`、`safe_mode`、`plugin_low_space`、`test`）。
* **安全状态**：`GET /api/v1/security`（`sec_guard` 链状态、`protected_ports` `[8085, 8086]`、只读探测 `silent_upgrade` 四项开关）。
* **原厂加速共存**：`GET /api/v1/vendors`（探测 `uu` `14554/16363` 与 `wanchen` 运行态，与本套件和平共存）。
* **存储状态**：`GET /api/v1/storage`（`/Plugin` 剩余空间与 `2,621,440 B` 底线预警）。

---

## 6. 家庭实用工具（HA / WOL / IPv6 / SideStore）

* **Home Assistant 桥接**（独立 `Authorization: Bearer <HA token>`）：
  * `GET /api/v1/ha/state`：在线 MAC、WAN 速率、过滤状态、安全模式、设备摘要，以及可选只读传感器字段 `system`（`cpu_percent`、`mem_total_bytes`、`mem_avail_bytes`、`temp_c`、`conntrack`、`conntrack_max`、`ffe_flows`、`plugin_issues`、`flash_free_bytes`）、`usb`（`present`、`bound`、`free_bytes`）、`pcdn`（`alert`、`ratio`、`suspect_count`、`top_uploaders`），均按 `omitempty` 返回。
  * `POST /api/v1/ha/action`：`wol`、`adblock_pause`、`adblock_resume`、`adblock_toggle`、`state`。
  * `GET / POST / DELETE /api/v1/system/ha-token`（管理员 Session + CSRF）：脱敏查询、轮换生成与永久停用。
* **网络唤醒（WOL）**：`GET / POST /api/v1/wol`、`DELETE /api/v1/wol/{id}`、`POST /api/v1/wol/{id}/wake`。
* **IPv6 动态前缀后缀放行墙**：`GET / POST /api/v1/ipv6`、`PATCH / DELETE /api/v1/ipv6/{id}`（仅允许低 64 位后缀，随 PPPoE/IPoE 重拨自动适配）。
* **SideStore 局域网回环反射器**：`GET / PATCH /api/v1/sidestore`（创建轻量 `sidestore` TUN `10.7.0.1/32`，不改全局 `ip_forward`）。

---

## 7. 恢复、系统维护、快照、便携备份与验签自升级

* **恢复与安全模式**：`GET /api/v1/recovery`、`POST /api/v1/recovery/exit-safe-mode`（`--dev-mock` 下另有 `simulate-crash`）。
* **系统信息与健康**：`GET /api/v1/system/info`（返回 `version`、`api_version`、`model`、`kernel`、`hardware` 能力档位快照与动态 `limits`）、`GET /api/v1/system/health`。
* **引导、时钟与体检**：`POST /api/v1/system/onboarding`、`POST /api/v1/system/clock/sync`（仅前向钳制与 SNTP，绝不回拨）、`POST /api/v1/system/doctor`（`clock`/`wan`/`dns`/`rules` 等有界检查）。
* **脱敏诊断包**：`POST /api/v1/system/diagnostics/export`（纯内存白名单 JSON，零闪存写入，绝不含口令/令牌/MAC/客户端 IP/内网域名/查询日志）。
* **可选口令便携备份**：`POST /api/v1/system/backup`（`export`/`preview`/`restore`；留空生成明文 `ZTEP0`，非空生成 `AES-256-GCM` 加密 `ZTEP1`，绝不含登录口令与令牌）。
* **路由器内置配置快照**：`GET / POST /api/v1/system/snapshots`、`POST .../{id}/pin`、`POST .../{id}/preview`、`POST .../{id}/restore`（恢复前自动建 `auto-before-restore` 保护快照并热重载）、`GET .../{id}/download`、`DELETE .../{id}`（按档位 `3/5/10/16` 槽位，支持锁定 `baseline`）。
* **单文件 Ed25519 验签自升级**（锚定 GitHub Releases）：
  * `GET / PATCH /api/v1/system/update`、`POST .../check`、`POST .../preview`、`POST .../apply`、`POST .../confirm`、`POST .../rollback`、`DELETE .../backup`。
  * 校验 CRC32 xz、静态 AArch64 ELF、`/Plugin` 底线与二进制末尾 **80 字节 `ZTEPSIG1` Ed25519 签名尾标**；采用 **1× 零拷贝硬链接** `.prev` 备份与 **35 秒 `HTTP 423 update_pending_readonly` 只读试用期**（异常早退自动回退）。

---

## 8. AI 调试与 Streamable HTTP MCP

### 8.1 管理员控制端点（仅 Session + CSRF，拒绝 AI Bearer）

| 端点 | 方法 | 说明 |
|---|---|---|
| `/api/v1/ai` | `GET` / `PATCH` | 查看/更新 `enabled`、`allow_write`、`allow_stock_tuning`、`allow_stock_web`、`disabled_tools`、33 项工具目录、`stock_tuning` 凭证与审计环；关闭 `allow_stock_tuning` 立即熔断 |
| `/api/v1/ai/skill` | `GET` | 导出内嵌的 [`skills/zteplus-router/SKILL.md`](../../skills/zteplus-router/SKILL.md)（支持 `?download=1`） |
| `/api/v1/ai/token` | `POST` / `DELETE` | 生成或轮换独立 AI Bearer 令牌，或吊销并关闭接入。已登录的管理面板也可通过 `GET /api/v1/ai` 读取当前令牌，请勿记录或分享完整响应。 |
| `/api/v1/ai/stock-web/verify` | `POST` | 验证原厂管理密码并独立保存，或传 `use_saved: true` 复验。默认 `enable: true`，验证成功后开启原厂网页接口 |
| `/api/v1/ai/stock-web/credential` | `DELETE` | 清除单独保存的原厂管理密码并关闭原厂网页接口 |
| `/api/v1/ai/stock-tuning` | `GET` | 查询 `stocktune.Status`（固件绑定凭证状态、能力探测、待确认事务与变更日志） |
| `/api/v1/ai/stock-tuning/{confirm,cancel,rollback-all}` | `POST` | 确认落盘、立即撤回当前待确认事务或按首次基线一键全量还原 |

完整版的 `AIStatus.plugin_tools` 单列每个插件的授权和可用性，内置工具数量及预设不包含这些条目。声明 `mcp.expose_status: true` 的插件首次安装默认开启只读授权（升级保留用户选择），管理员也可在「AI 与 MCP」页直接开关或在插件配置页通过 `PUT /api/v1/rpkg/{id}/config` 调整 `mcp_enabled`（均需面板会话与 CSRF 校验）。已授权插件即使处于停机/崩溃态仍可调用只读 `plugin_status_<id>(include_logs)` 排查故障。详情见[插件界面与 MCP](RPKG-V1.md#5-插件界面与-mcp)。

### 8.2 `/api/v1/mcp`（Streamable HTTP MCP，`Authorization: Bearer <AI token>`）

* **Level 1 · 19 个只读诊断与遥测工具**：`router_digest`（单次模块化只读汇总，`window` / `sections`）、`router_status`、`router_doctor`、`router_logs`（新增 `source`: `kernel`/`boot`/`usb_archive`、`level: "warn_error"`、`since_minutes`）、`router_iptables_stats`（新增 `conntrack_summary`、`conntrack_top_n`）、`traffic_stats`（新增 `include_devices`、`device_days`［USB 可达 365］、`include_daily`［超过 500 行时截断并返回 `daily_truncated`/`daily_total_count`］、`include_telemetry`、`telemetry_window`、`include_incidents`）、`dns_logs`、`adblock_status`、`adblock_lookup`、`net_capture`、`net_probe`、`dns_status`（新增 `include_analytics`、`analytics_limit`）、`dns_probe`、`devices_list`、`config_export`、`config_backups_list`、`stock_wifi_status`、`stock_hardware_perf`（新增 `include_processes`、`include_sockets`、`include_routes`）、`stock_csp_inspect`。
* **Level 2 · 6 个标准写工具**：`dns_update`、`adblock_control`、`device_update`、`utilities_manage`、`config_backup`、`config_push`（默认 `dry_run: true` + `auto_backup: true` fail-closed + 失败自动热回滚）。
* `config_push` 预览按手动保存时的规则合并并校验 DNS 设置，包含双 WAN 的第二线路。标量变更返回前后值，列表变更只显示数量。校验通过且 `changes` 为空时，执行请求返回 `applied: false` 和空的 `applied_sections`，保留已有保护快照，写入计数不变。
* **Level 3 · 6 个受控原厂底层调优工具**（默认锁定，须 `ZTEPlus-Tool` 核验同固件冷备签发 `stock-tuning-attestation.json` 且管理员二次确认）：`stock_runtime_tune`、`stock_wifi_tune`、`stock_dhcp_leases`、`stock_port_forward`、`stock_system_prefs`、`stock_tuning_control`。
* **2 个原厂网页工具**默认锁定，独立于底层调优授权。验证原厂密码并开启 `allow_stock_web` 后可用 `stock_web_status` 查询。使用 `stock_web_manage` 还须开启 `allow_write`，默认 `dry_run: true` 仅预览。两项均受 `disabled_tools` 限制。
* **桌面转接**沿用 `zteplus-companion` 服务名。六个原 `companion_*` 标识仅用于兼容报错，既不发布，也不执行。路由器离线时请打开工具箱手动维护。
* **3 个只读资源**：`zteplus://status`、`zteplus://config`、`zteplus://guide`。
* **3 个提示词模板**：`diagnose-site`、`optimize-network`、`diagnose-plugin`。

> **永久排除红线**：管理员口令、会话、AI/HA 令牌、自升级、Wi-Fi 密码/SSID、WAN 拨号凭据、MTD 裸分区与管理端口转发（`22/23/53/80/443/8085/8086/9099`）永久不对 AI 开放。
