# RPKG v1 / v1.1 / v1.2 包格式与宿主契约

RPKG v1（`.rpkg`，Router Package，向后兼容 v1.1 与 v1.2 扩展字段）是 ZTEPlus 2.0 / 2.1 / 2.2 / 2.3 的统一扩展包格式，面向**零刷机路由器上的真实原生服务与工具**设计。核心原则是：**宿主提供通用能力与运维安全底线，开发者决定功能实现，机主自主选择信任与安装。**

---

## 1. 归档格式与可选签名

- 支持标准 `.tar.gz`（默认）、未压缩 `.tar`（推荐用于 Lite 单槽，可配合 `<entry>.xz` 压缩主程序）或 `.tar.xz`。
- 根目录必须包含 `manifest.json`；可选包含 `ui-schema.json`、`templates/`（零 `reflect` 轻量配置模板，语法见第 3 节）、`defaults/`（`config_files` 首次安装默认种子文件）、静态页面目录、`bin/` 可执行程序、`scripts/` 钩子脚本与 `signature.sig`。
- **热加载免重启**：插件的安装、更新、修改配置、启停与卸载均在宿主内热加载生效，**绝不重启路由器或 ZTEPlus 面板**。
- **最简脚本打包**：本地自制脚本插件无需依赖 `cmd/rpkg`，直接执行 `tar czf my.rpkg manifest.json bin/run.sh` 即可打包上传；解包时宿主会自动将 `#!` 脚本中的 `\r\n` 换行符规范化为 `\n`，避免 Windows 编辑的脚本在 BusyBox 下报 `/bin/sh^M: not found`。
- **路径与安全边界**：只允许普通文件与目录，拒绝符号链接、硬链接、设备节点、绝对路径与 `..` 路径穿越。完整版包体上限 `32 MiB`（展开 `64 MiB`）；Lite 单槽包体上限 `4 MiB`（展开 `8 MiB`）。
- **可选 Ed25519 签名**：
  - 签名消息为 `rpkg-v1\n` 拼接 `manifest.json` 原始字节，64 字节裸签名写入 `signature.sig`，同时在 `manifest.json` 记录 `publisher`（公钥 SHA-256 十六进制）。
  - 公钥文件格式为 `rpkg-v1-public <64 位十六进制>\n`。
  - 面板和工具链区分三种状态：`verified`（已核对公钥）、`signed_unverified`（带签名但未提供公钥）、`unsigned`（未签名本地包）。**允许机主直接上传未签名本地自制包**，并在界面明确标注来源状态。

---

## 2. 清单结构（`manifest.json`）

```json
{
  "format": 1,
  "id": "my-service",
  "name": "示例服务",
  "version": "1.0.0",
  "revision": 1,
  "description": "简短功能说明",
  "icon": "assets/icon.svg",
  "author": "Author",
  "homepage": "https://example.com",
  "arch": "arm64",
  "kind": "service",
  "entry": "bin/main",
  "args": ["-c", "${RPKG_CONFIG_DIR}/config.yaml"],
  "restart": "on_failure",
  "memory_mb": 32,
  "privileged": false,
  "config_files": [
    { "name": "config.yaml", "description": "主配置文件" }
  ],
  "network": {
    "dns_port": 1056,
    "lan_ports": ["8080/tcp"]
  },
  "web_ui": {
    "port": 9090,
    "path": "/",
    "mount": "panel",
    "title": "管理面板"
  },
  "actions": [
    { "id": "reload", "label": "重载规则", "command": "scripts/reload.sh", "timeout_s": 15 }
  ],
  "mcp": {
    "expose_status": true
  }
}
```

关键字段说明：
- `id`：小写字母、数字、连字符，长度 2–32（`^[a-z0-9][a-z0-9-]{1,31}$`）。
- `icon`（可选）：包内相对图标路径（支持 `.png` / `.webp` / `.jpg` / `.jpeg` / `.svg`，不超过 `64 KiB`）；未声明时在面板使用默认占位图标，机主亦可在面板插件「配置」中随时上传或重置自定义图标（经 `/api/v1/rpkg/{id}/icon` 以 `sandbox` CSP 安全返回并同步展示于卡片与左侧菜单）。
- `arch`：`arm64`、`armv5` 或 `any`（兼容别名 `linux-arm64` / `aarch64`、`linux-armv5-soft` / `arm5`）。
- **多变体 Release 自动分发命名约定**：同一插件仓库可在单个 GitHub Release 同时上传多个架构或体积变体（如 `<id>-arm64.rpkg` 完整版、`<id>-arm64-slim.rpkg` 精简版、`<id>-arm64-shared.rpkg` / `<id>-any-shared.rpkg` 共享运行时薄壳、`<id>-armv5.rpkg` Lite 版、`<id>-any.rpkg` 社区 Lua / 脚本 / 静态页包；变体共用相同 `manifest.id` 以保持配置与状态平滑互通）。ZTEPlus 社区市场与自动更新会根据路由器本机架构、已安装的共享运行时（如 `zteplus-box` / 内建 `builtin_applets`）及 `/Plugin`（或已绑定 USB 卷）可用空间（含同仓库原地升级可回收空间）自动推荐与分发最优变体：空间充裕机型默认选中完整版，紧凑机型自动回落至精简版，已命中共享运行时/内建 applet 时优先推荐薄壳版。社区零编译轻量插件推荐声明 `arch: "any"` + `requires_pkg` 复用 `zteplus-box (>= 2.6.0)`（仅用基础能力可填 `>= 2.5.0`），单包仅约 **`4–20 KiB`**。
- `kind`：`service`（常驻服务）、`task`（单次或定时任务）、`page`（纯静态网页，零后台进程；**严格仅限静态托管**：必须声明 `web_ui.static_dir`，且禁止声明 `web_ui.port`、`web_ui.auto_port` 或 `web_ui.unix_socket`）或 `runtime`（`v2.1+` 共享运行时包：不常驻、零 `privileged` 权限、禁止网络钩子，供其他插件通过 `requires_pkg` 单层复用）。
- `min_host_version`（`v2.1+` 可选）：要求宿主最低版本号（如 `"2.1.0"`），低于该版本时宿主与市场拒绝安装并提示升级。
- `requires_pkg`（`v2.1+` 可选）：声明单个共享运行时依赖（`{ "id", "min_version", "repo", "optional" }`），严格限制为 **1 层扁平依赖**（`runtime` 包不可再声明 `requires_pkg`，无传递依赖与环路）；启动时宿主自动注入 `RPKG_DEP_DIR` 与 `RPKG_DEP_BIN`，强依赖（`optional: false`）在仍有依赖插件安装时禁止卸载该运行时；独立完整包可设 `optional: true` 实现“未装运行时照常独立跑、已装运行时自动共享代码页”。
- `requires`（`v2.1+` 可选）：声明硬件与存储门禁（`{ "min_ram_mb", "capabilities": ["usb", ...], "storage": "any" | "usb_preferred" | "usb_required" }`）。
- `entry`：静态 ELF 二进制（支持 `<entry>.xz` 自动解压）或 `#!/bin/sh` 脚本（`kind: "runtime"` 时可选）；`args` 支持 `${RPKG_*}` 环境变量展开。
- `entry_mode`（`v2.1+` 可选）：默认 `"extract"`（安装时解压 `<entry>.xz`）；设为 `"xz_runtime"` 时在闪存中保留压缩后的 `<entry>.xz` 节省 35%–45% 空间，启动时由宿主按 SHA-256 原子解压至 `tmpfs` 内容寻址缓存（跨同源薄壳共享、零重复解压、零 BusyBox 校验命令依赖）。**预检规则（`v2.2+`）**：`xz_runtime` 包的 `.xz` 在闪存上保持压缩态，安装空间预检仅计算一次压缩后占用（`needed := peak`），不再重复叠加 `xzSize`。
- `schedule`（`v2.1+` 可选，仅限 `kind: "task"`）：声明定时调度规则（支持 `@every 30s`–`168h` 或标准 5 字段 cron 如 `*/5 * * * *`）；启用后由宿主按周期拉起并退出，平时保持 **0 常驻进程与 0 常驻内存**。
- `reload`（`v2.1+` 可选）：配置保存后的零中断热重载方式，支持 `"sighup"` 或包内相对脚本路径（如 `"scripts/reload.sh"`）；热重载失败时自动回退标准重启。
- `healthcheck`（`v2.1+` 可选，仅限 `kind: "service"`）：运行期探活配置（`{ "http_path", "interval_s", "timeout_s", "retries" }`），连续探测失败达阈值自动触发自愈重启并计入熔断保护。
- `host_api`（`v2.1+` / `v2.2+` 及后续版本可选）：声明需要访问的宿主回环能力桥最小权限集合，可选 `"notify"`（默认向后兼容）、`"devices:read"`、`"network:read"`、`"events:sub"`、`"summary:write"`、`"plugins:read"`（`v2.2 / RPKG v1.2` 新增只读插件拓扑枚举），以及只读遥测权限 **`"traffic:read"`**、**`"dns:read"`**、**`"system:read"`**；安装预览醒目展示并在服务端按令牌逐接口强校验（未声明或方法不符一律返回 `HTTP 403`）。
- `memory_mb`：服务插件内存限额（`0–512`，默认 ARM64 32 MiB / ARMv5 16 MiB）。完整版核心进程采用 Go 运行时软限（`GOMEMLIMIT`，未指定时按硬件档位设置）。宿主尝试为每个服务插件单独创建 `cgroup v1` memory 组并加入进程。以 `cgroup_active` 确认硬限是否生效，未生效时 RSS 仅用于观测。Lite 的软看门狗见第 6 节。
- `cpu_affinity`：可选 CPU 亲和性调度提示（`auto` 默认全核、`non_cpu0` 在多核机型通过原子 `StartPinned` 绑定至 CPU1 以避开 CPU0 软中断核，或指定核编号 `0–15`），面板卡片会在非默认时显示当前绑定策略。
- `stop`：可选停止清理钩子脚本路径（如 `scripts/down.sh` 或在线脚本插件的 `bin/stop.sh`）；在**手动停止**与**进程崩溃清理（`Tick` 回收）**两种路径下均会以 5 秒超时执行，输出写入插件内存日志环。
- `config_files` 与 `defaults/`：首次安装某 `config_files` 条目且 `${RPKG_CONFIG_DIR}/<name>` 不存在时，优先使用清单内非空 `default` 文本，其次从包内 `defaults/<name>` 复制初始种子（权限 `0600`）；升级插件时保留用户已有配置，不覆盖。
- `privileged`：默认 `false`；设为 `true` 时允许使用 `network.net_up` / `network.net_down` 自定义钩子脚本及宿主原生网络能力（如 `/dev/net/tun`），面板安装预览会醒目标注高权限。

### 去中心化社区市场 Topics 契约（Market v2）

ZTEPlus 社区插件市场完全基于公开 GitHub 仓库的 Topics 与 `/releases/latest` 动态发现，**无中心化注册表、无官方审核、无遥测上报**：

- **发现 Topic（必选）**：`zteplus-plugin`（配合公开且未归档仓库及正式非 Draft/Pre-release 的 Release）。
- **标准分类 Topics（7 选 1，长期固定，优先级高于关键词回退）**：
  - `zteplus-cat-network` — **网络与互联**（WireGuard、Tailscale、DDNS、智能流控、内网穿透、组网与流量转发等）
  - `zteplus-cat-dns` — **DNS 与过滤**（内网域名解析、加密 DNS、广告/追踪过滤、自定义解析等）
  - `zteplus-cat-security` — **安全与管控**（家长控制/上网时段管控、设备隔离、防火墙审计、ACME 证书管理等）
  - `zteplus-cat-monitor` — **监控与诊断**（全屋抓包、内网测速、流量/延迟监控、诊断与指标采集等）
  - `zteplus-cat-smarthome` — **智能家居与通知**（米家、Home Assistant、MQTT、在离家联动、消息推送、WOL 等）
  - `zteplus-cat-storage` — **存储与下载**（USB 挂载、SMB/WebDAV/文件索引、轻下载、文件同步与备份等；面向带 USB 接口机型预留）
  - `zteplus-cat-tools` — **实用工具**（纯前端页面插件、快捷脚本、终端工具、通用小组件等；未命中前 6 类时默认归入）
- **可选硬件能力 Topics**：
  - `zteplus-lite` — 明确提供 `armv5` 或 `any` 构建并兼容 `ZTEPlus-Lite` 单槽机型（如 E2631 Lite），市场卡片自动展示「兼容 Lite」微标。
  - `zteplus-usb` — 依赖外接 USB 存储扩展（如 BE7200 Pro+ 等带 USB 接口机型），市场卡片与安装详情自动展示「需 USB 存储」提示，避免无 USB 机型误装。
- **渲染与兼容规则**：未携带 `zteplus-cat-*` 的历史仓库自动回退至关键词分类；控制台自动隐藏空分类 Tab（社区新增匹配插件后自动显示，无需更新宿主固件），并过滤 `zteplus-plugin`、`zteplus-cat-*`、`zteplus`、`router`、`golang` 等通用噪声标签。
- **问题插件市场下架机制（`market-delisted.json`）**：
  - 清单内嵌于 `src/zteplus/internal/server/assets/market-delisted.json`（格式 `{"v": 1, "repos": ["owner/repo"]}`，上限 8 KiB / 128 条，仅允许精确 `owner/repo` 大小写无关匹配，禁止通配符/正则/作者级封禁，官方命名空间 `MiohalationM/*` 始终豁免；零额外联网请求与零遥测，镜像侧部署时可直接复用同一份 JSON 同步过滤）；
  - **严格限定作用面**：仅覆盖市场搜索列表过滤、市场直接粘贴仓库查 Release/安装拦截（返回 `HTTP 410 Gone`、`error: "market_delisted"` 中性提示且零外部 HTTP/安装调用）以及后台/手动市场更新检查跳过（状态 `delisted`）；
  - **绝不干预本地控制权**：已安装插件的启停、配置、卸载、回滚以及用户自行执行的本地 `.rpkg` 导入完全不受下架清单影响；问题修复后从 `repos` 移除条目即可恢复上架。

### USB 外部存储（v2.1 Beta）

**[迁移与日志归档](../PLUGIN-BETA.md#usb-迁移与日志归档)** 沿用原有卷标记、插件目录、注册表、日志环和宿主定时检查。接口均以 `/api/v1` 为前缀，写请求需要面板会话和 CSRF 校验。

- `PUT /rpkg/{id}/storage` 接收当前插件的 `etag`、绑定分区的 `volume_id` 和 `storage`（`usb` 或 `internal`）。只允许迁移未运行且未被占用的插件，目标存在同名目录时保留双方原件。
- `PUT /rpkg/usb/logs` 接收 `volume_id` 及两个布尔开关 `events`、`plugin_logs`。解绑后清除开关，已归档文件保留。`GET /rpkg/usb` 同时返回开关、弹出状态、归档和合并条数、插件缓冲溢出字节数及写入错误。
- 每轮最多处理 64 条时间线事件和 256 行插件输出，插件共用 64 KiB 读取预算，轮换读取起点。确认写入后才移动内存游标，空闲时无需创建归档文件或写入闪存。

完整版宿主在保留内置 `/Plugin`（严格维持 `≥ 2.5 MiB` 剩余空间底线；Lite 单槽机型驻留 `/status` 并维持 `≥ 2.50 MiB` 余量）的前提下，新增只读发现、隔离绑定的 **USB 外部存储插件托管（Beta）**：

- **零干扰发现与隔离标识**：仅解析 `/proc/mounts` 发现可移动/USB 挂载点（自动过滤系统伪文件系统与内置闪存分区），**绝不调用 `umount`、不改动原厂挂载点，对原厂 Samba/FTP 零干扰**。绑定时仅在卷根目录创建隔离的 `.zteplus/` 与随机十六进制 `.zteplus/volume-id` 标记，插件包与持久化 `data/` 均位于 `.zteplus/plugins/<id>/`。
- **空间上限与安全底线**：单个 USB 插件包体上限 **`128 MiB`**（`USBMaxPackage`），展开上限 **`256 MiB`**（`USBMaxExpanded`），绑定及每次安装均要求卷可用空间保留 **`≥ 64 MiB`**（`USBFloorBytes` / `MinBindBytes`）底线；临时文件与可再生缓存仍置于 `${RPKG_RUNTIME_DIR}`（`tmpfs`）。
- **文件系统执行分级**：
  - `ext4` / `ext3` / `f2fs` / `btrfs` / `xfs` 且未带 `ro` / `noexec` 挂载选项时，直接原生执行。
  - `FAT32` / `exFAT` / `NTFS`（或带 `noexec` 挂载）时，宿主自动将入口二进制与脚本按 SHA-256 原子暂存至 `tmpfs` 内容寻址 `.exec-cache/<sha256>/` 目录执行，对插件代码完全透明。
- **插拔生命周期与零误报**：
  - 冷启动时 U 盘未接入或 `volume-id` 不匹配，自启插件进入 **`waiting_usb`** 状态（不计崩溃次数、不报 `failed`）；
  - 运行期热拔出或执行 **`EjectUSB`**（`POST /api/v1/rpkg/usb/eject`；若仍有安装或自定义动作在途则返回忙碌冲突 `ErrBusy`）时，趁卷仍可访问先行触发 `stop` 清理钩子并切至 **`usb_detached`**（不触发崩溃退避），强依赖（`optional: false`）的内置插件同步安全停机，软依赖（`optional: true`）插件不受影响继续运行；
  - 市场卡片与 `zteplus-cat-storage` / `zteplus-usb` Topic 联动，标注存储目标并结合 `fits_usb` 校验空间预算。

---

## 3. 运行时环境（无空 `chroot` 牢笼）

插件进程在路由器真实根文件系统上直接运行，可直接访问 `/etc/ssl/certs`（HTTPS CA 证书）、`/etc/resolv.conf`、`/dev/urandom` 与 `/dev/net/tun`（若内核支持），同时享有独立进程组（`Setpgid` + `Pdeathsig`）确保停止或宿主退出时子进程一并清理。插件安装、配置保存、启停、升级回退与卸载全程热加载，不重启路由器或 ZTEPlus 面板。

| 环境变量 | 说明 |
|---|---|
| `RPKG_ID` | 插件 ID |
| `RPKG_INSTANCE` | 本次启动实例标识 |
| `RPKG_VERSION` | 当前版本号 |
| `RPKG_PKG_DIR` | 插件解包目录（二进制、模板与静态资源） |
| `RPKG_CONFIG_DIR` | 插件配置目录（表单 `main.json`、渲染模板与 `config_files` 均落于此） |
| `RPKG_DATA_DIR` | 插件持久化可写数据目录（可存缓存、数据库、规则集；停用保留，卸载清除） |
| `RPKG_RUNTIME_DIR` | `tmpfs` 临时运行目录（PID、Unix Socket、临时文件，零闪存磨损） |
| `RPKG_LAN_IP` | 路由器局域网 IP（如 `192.168.5.1`） |
| `RPKG_LAN_BRIDGE` | 路由器局域网桥接口名（如 `br0`） |
| `RPKG_DNS_PORT` | ZTEPlus 本地 DNS 端口 |
| `RPKG_UPSTREAM_DNS` | 宿主无环路本机回环上游 DNS（`127.0.0.1:<port>`，复用面板优选加密上游与 LRU 缓存，跳过插件回环；未启独立解析时回落至原厂 DNS） |
| `RPKG_NOTIFY_URL` | 宿主通知中心回环桥地址（`http://127.0.0.1:<port>/notify`，`v2.0.2+` 自动注入，仅本机可达） |
| `RPKG_NOTIFY_TOKEN` | 本次启动或动作的一次性随机鉴权令牌（`v2.0.2+` 自动注入，停止或动作结束后立即吊销） |
| `RPKG_HOST_API` | 宿主回环能力桥根地址（`http://127.0.0.1:<port>`，`v2.1+` 自动注入，受 `manifest.host_api` 权限集合约束） |
| `RPKG_HOST_TOKEN` | 宿主能力桥一次性 Bearer 令牌（`v2.1+` 自动注入，随停机立即吊销） |
| `RPKG_HOST_VENDOR` | 宿主路由器平台标识（如 `zte` / `generic`，`v2.1+`） |
| `RPKG_HW_TIER` | 宿主资源档位（`compact` / `standard` / `pro` / `ultra`，`v2.1+`） |
| `RPKG_STORAGE_TIER` | 当前插件所处存储层（`flash` / `usb`，`v2.1+`） |
| `RPKG_USB_DIR` | 当前已绑定且就绪的外置 USB 存储卷挂载点（对 USB 插件为隔离插件根目录，对内置插件为活动卷挂载点；未绑定或未接入时不注入，`v2.1+`） |
| `RPKG_USB_DATA_DIR` | 当前插件专属的隔离 USB 数据目录（`<usb_mount>/plugin-data/<plugin-id>`，权限 `0700`）。仅在 USB 已绑定、经 `volume-id` 与 `os.OpenRoot` / 同设备 / 无符号链接核验可写且可用空间高于 `64 MiB` 底线时自动注入（适用于 USB 插件、`task` 和声明 `requires.storage: "usb_preferred"` 的闪存 `service`，含其动作）；未绑定、只读、已弹出或空间不足时省略该变量。安全弹出会停止获配该目录的运行中插件，不影响无 USB 依赖的普通闪存服务 |
| `RPKG_BUILTIN_BOX` | 当宿主以 `zteplus-compact` 形态构建并内嵌纯标准库 applet 时注入的宿主可执行文件路径（薄壳可通过 `"$RPKG_BUILTIN_BOX" --applet --has <name>` 与 `--applet <name>` 调用，`v2.1+`） |
| `RPKG_DEP_DIR` | 声明 `requires_pkg` 时注入的共享运行时解包目录（`v2.1+`） |
| `RPKG_DEP_BIN` | 共享运行时声明 `entry` 时注入的就绪可执行路径（含 `xz_runtime` 内容寻址缓存路径，`v2.1+`） |
| `RPKG_ADMIN_PORT` | 声明 `web_ui.port` 或 `web_ui.auto_port: true` 时自动注入 |
| `RPKG_ADMIN_SOCKET` | 声明 `web_ui.unix_socket: true` 时注入的本机 Unix Socket 路径（`v2.1+`） |
| `RPKG_PLUGIN_DNS_PORT` | 声明 `network.dns_port` 或 `network.auto_dns_port: true` 时注入的实际 DNS 端口（`v2.1+`） |
| `RPKG_REDIRECT_TCP_PORT` / `RPKG_REDIRECT_UDP_PORT` | 声明静态或 `auto_redirect_*` 时注入的实际透明转发端口（`v2.1+`） |

> **内建 applet 探测说明**：宿主并未向插件进程注入 `RPKG_BUILTIN_APPLETS` 环境变量；内建 applet 清单在控制台市场接口（`POST /api/v1/rpkg/market`）的 `builtin_applets` 字段中返回，插件运行时可直接执行 `"$RPKG_BUILTIN_BOX" --applet --list` 或 `"$RPKG_BUILTIN_BOX" --applet --has <name>` 查询。

- **实时日志**：完整版自动捕获插件 `stdout`/`stderr` 最近 **64 KiB** 至内存环缓冲（Lite 为 **16 KiB**），直接在面板「日志」弹窗查看（支持「自动跟随 (2s)」实时轮询，页面隐藏自动暂停），零闪存写入。
- **配置与在线脚本方式**：
  1. 完整版的 `ui-schema.json` 声明表单字段（支持 `text` / `number` / `integer` / `bool` / `select` / `secret` / `textarea` / `address` / `port`，以及 `v2.1+` 路由器语义选择器 **`device`** / **`devices`** / **`interface`** / **`usb_path`**），保存后写入 `${RPKG_CONFIG_DIR}/main.json` 并自动将包内 `templates/` 渲染至 `${RPKG_CONFIG_DIR}/`（自动剥离 `.tmpl` 后缀，内容未变时跳过写入以减少闪存磨损，新文件权限 `0600`）；
     - **零 `reflect` 轻量模板语法（`src/zteplus/internal/rpkg/template.go`）**：为控制静态二进制体积、避免引入 Go `reflect`，宿主实现了精简模板引擎而非完整 Go `text/template`：
       - 变量插值：`{{ .key }}`（仅支持顶层扁平键名，缺失或 `nil` 输出空字符串）；
       - 条件分支：`{{ if .key }}...{{ else }}...{{ end }}` 与 `{{ if not .key }}...{{ end }}`（支持嵌套；非空字符串、非零数字与 `true` 为真）；
       - 默认值与转义：`{{ default "回退值" .key }}`、`{{ json .key }}` / `{{ .key | json }}`、`{{ yamlQuote .key }}` / `{{ .key | yamlQuote }}`（`default` 后可继续接 `| json` 或 `| yamlQuote`）；
       - **刻意不支持**：`{{- ... -}}` 去空白语法、`range`、`with`、`else if`、`define`/`template`、嵌套路径（`.a.b`）、比较/算术表达式及自定义函数。
  2. `config_files`：声明式原始配置文件编辑器，适合直接编辑复杂 `YAML`/`JSON`/`TOML` 配置；首次安装支持通过字段 `default` 或包内 `defaults/<name>` 播种初始内容；
  3. **在线脚本编辑器（完整版）**：通过 `POST /api/v1/rpkg/script` 在面板直接创建或更新 `run.sh` / 可选 `stop.sh` / 原始配置文件、`memory_mb`、`cpu_affinity` 与开机自启（`GET /api/v1/rpkg/{id}/config` 同步返回 `config_files`、`run_script` 与 `stop_script`）。

- **宿主能力桥（`v2.1+` / `v2.2+`，兼容 `v2.0.2+` 通知桥）**：
  - 所有请求均需携带 `Authorization: Bearer $RPKG_HOST_TOKEN`（或 `X-RPKG-Notify-Token`），未在 `manifest.host_api` 声明的权限一律返回 `HTTP 403`：
    - `POST $RPKG_NOTIFY_URL`（等价 `$RPKG_HOST_API/notify`，`notify` 默认开放）：向已配置通知渠道投递纯文本 JSON `{"title","message","level","key"}`（HTTP 请求体严格 `≤ 4 KiB`，正文 `message` 上限 `1,000` 个 Unicode 字符，标题 `title` 上限 `120` 个字符，**不支持附件**）。
    - `GET $RPKG_HOST_API/v1/devices`（需 `devices:read`）：读取宿主跨品牌归一化的在线设备表（脱敏不含凭据）。
    - `GET $RPKG_HOST_API/v1/network`（需 `network:read`）：读取 `lan_ip`、`lan_bridge`、`wan_iface`、`hw_tier`、`vendor` 等只读网络快照。
    - `GET $RPKG_HOST_API/v1/events`（需 `events:sub`）：订阅宿主实时 SSE 事件流（30s `: ping` 心跳）。支持事件主题：既有 `device_online`、`device_offline`、`wan_changed`，以及新增 `pcdn_alert`、`device_new`、`health_alert`、`day_rolled`。其中 `wan_changed` 标准信封为 `{"type":"wan_changed","time":"...","payload":{"iface":"ppp0","up":true}}`（消费端建议同时兼容扁平字段与 `payload` 嵌套结构）；时钟未同步（`clock_suspect`）期间宿主自动抑制误报 `day_rolled`。
    - `POST $RPKG_HOST_API/v1/summary`（需 `summary:write`）：上报最多 256 字符的结构化业务摘要与最多 6 项短指标（仅驻留内存，实时展示于插件卡片与只读 MCP `plugin_status_<id>`）。
    - `GET $RPKG_HOST_API/v1/plugins`（`v2.2 / RPKG v1.2` 新增，需 `plugins:read`）：返回 `{"plugins": [...]}`，仅包含严格脱敏的只读拓扑字段：`id`、`name`、`kind`、`running`、`state`、`web_ui_path`、`direct_ui_url`、`active_admin_port`、`lan_ports`；**绝不返回**插件配置、表单值、密钥、令牌或公网 IP（`rpkg dev` 同步提供 Mock 实现；面向 `2.1.x` 宿主的插件遇到 `403`/`404` 应优雅降级）。
    - `GET $RPKG_HOST_API/v1/traffic/summary`（需 `traffic:read`）：返回 `{"ok": true, "traffic": ...}` 只读全屋流量与负载摘要（宿主未绑定回调时返回 `{}`）。
    - `GET $RPKG_HOST_API/v1/traffic/devices?days=7&daily=0|1`（需 `traffic:read`）：返回 `{"ok": true, "report": ...}` 分设备流量报表；`days` 默认 `7`、钳制在 `1..30`，`daily=1` 或 `true` 附带按日明细。
    - `GET $RPKG_HOST_API/v1/dns/stats`（需 `dns:read`）：返回 `{"ok": true, "dns": ...}`（对应 `dnsguard.DNSPublicStats`）。**隐私边界硬约束**：仅返回聚合计数（`day`、`queries_today`、`blocked_today`、`failed_today`、`queries_total`、`blocked_total`、`failed_total`、`block_rate`）、上游健康与分位延迟（`upstreams`：`upstream`、`queries`、`wins`、`failures`、`p50_ms`、`p95_ms`、`samples`）及按设备计数（`top_devices`：`mac`、`queries`、`blocked`、`failed`）；**绝不返回任何域名**（刻意省略 `top_blocked`、`top_queried`、`top_failing` 及单设备查询/拦截域名列表）。
    - `GET $RPKG_HOST_API/v1/system/health`（需 `system:read`）：返回 `{"ok": true, "health": ...}` 只读系统健康快照（宿主未绑定回调时返回 `{}`；面向旧版宿主时 `traffic:read` / `dns:read` / `system:read` 遇到 `403`/`404` 应优雅降级）。

---

## 4. 原生网络接入与 DNS 协作

<a id="network-hooks"></a>

完整版支持以下网络能力。插件按需声明，宿主在重启后恢复已启用的配置。

1. **标准 DNS 上游（`network.dns_port`）**：
   - 插件在 `127.0.0.1:<dns_port>` 提供标准 UDP/TCP DNS 服务；
   - 机主在插件配置页选择作用范围：`off`（关闭）、`lan`（全屋局域网，自动跳过 `direct_clean` / UU 共存 / 已暂停设备）或 `devices`（仅指定 MAC 设备）；
   - `dnsguard` 将请求交给插件处理，插件异常或超时时自动回落到 ZTEPlus 内置 DNS；插件内部可通过 `RPKG_UPSTREAM_DNS` 直接复用宿主测速优选后的加密上游与缓存而不会形成转发环路。
2. **原生内核 `REDIRECT` 转发（`network.redirect_tcp_port` / `redirect_udp_port` / 可选 `redirect_cidrs`）**：
   - 宿主在 `iptables -t nat` 中为插件创建独立的 `ZTEPLUS_PLUG_<ID>` 链，按管理员选择的设备范围应用端口规则。内核支持 `ip6table_nat` 时可按需启用 IPv6 规则。
   - 声明可选 `network.redirect_cidrs`（最多 16 个非 `/0` CIDR）时，仅将匹配目标网段的连接转入插件端口，其余局域网直连流量继续走原厂硬件加速路径；省略时保持既有全网段接管行为。
   - 默认跳过路由器本机、局域网与组播保留网段、DNS/DHCP、原厂 UU 端口、`direct_clean` 与已暂停设备。
   - 防火墙重建后，宿主重新同步规则。插件停止、崩溃熔断或卸载时，宿主清理对应链。工具箱应急清理脚本 `zteplus-watchdog-cleanup.sh` 会清理全部 `ZTEPLUS_PLUG_*` 链。4B8 上须根据 `-S` 输出按规则内容删除，禁止按行号删除。
3. **高级自定义钩子（`privileged: true` + `network.net_up` / `net_down`）**：
   - 插件可在服务启动后执行 `net_up`，在停止前执行 `net_down`。脚本应只清理本插件创建的资源。

例如，官方独立插件 [`zteplus-plugin-home-dns`](https://github.com/MiohalationM/zteplus-plugin-home-dns) 只声明 `dns_port: 1056`，为 NAS 等家庭设备提供内网域名解析；[`zteplus-plugin-lan-speed`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) 仅提供内网测速界面，无需声明网络钩子。

---

## 5. 插件界面与 MCP

- **静态页面与 HTTP 后台反代（`web_ui`）**：
  - 声明 `static_dir` 时由宿主经 `/api/v1/rpkg-ui/<id>/` 直接提供静态资源；`kind: "page"` 必须使用 `static_dir` 且禁止设置 `port`、`auto_port` 或 `unix_socket`；
  - **声明式宿主界面插槽（`web_ui.device_action`）**：插件严禁向宿主页面直接注入脚本或修改宿主 DOM，仅允许通过 `manifest.json` 声明挂载宿主预留的标准插槽。声明 `web_ui.device_action: { "label": "...", "path": "/#mac={mac}" }`（`label` ≤ 32 字符；`path` 可选，默认 `/#mac={mac}`，仅允许 `/` 或 `#` 相对路径，支持 `{mac}`、`{ip}`、`{name}` 自动 URL 编码，推荐放在 `#` 片段中避免设备标识进入服务端日志）且插件已安装运行时，宿主自动在「联网设备」弹窗渲染统一风格按钮并通过隔离 `iframe` 打开对应页面；插件未安装或已停止时宿主界面零残留；
  - 控制台对静态与内嵌插件页面下发严格 CSP（含 `script-src 'self'`），**禁止内联 `<script>` 标签**，脚本须放在独立外部文件（如 `app.js`）并通过 `<script src="app.js" defer></script>` 引入（参考 [`plugins/ui-starter/`](../../plugins/ui-starter/)）；
  - 声明静态 `port`、`auto_port: true`（宿主动态分配回环高端口）或 `unix_socket: true`（宿主通过 `${RPKG_RUNTIME_DIR}/ui.sock` 代理，彻底消除端口冲突）时，由宿主经 `/api/v1/rpkg-ui/<id>/` 反向代理（支持实时 SSE / WebSocket 流式透传，自动剔除请求 `Cookie`/`X-CSRF-Token` 与响应 `Set-Cookie`，改写 `Origin` 为目标地址并修正绝对路径 `Location` 重定向），在面板内以同源 `SAMEORIGIN` iframe 挂载；原生界面 SDK `/api/v1/rpkg-sdk/bridge.js` 提供 `ZTEPlusSDK.context(force)`（读取 `/api/v1/rpkg-sdk/context` 跨品牌环境上下文）与 `ZTEPlusSDK.toast(msg, tone)`（向父窗口弹出统一风格提示）。
- **只读 MCP（`mcp.expose_status`）**：声明 `mcp.expose_status: true` 的插件首次安装默认开启只读 MCP（仍受全局 AI 开关与单插件开关控制，升级时保留用户设定）；暴露只读状态工具 `plugin_status_<id>(include_logs)`（ID 中 `-` 转为 `_`，可按需附带内存环缓冲日志片段）及诊断提示模板 `diagnose-plugin`，不泄露配置与凭据。
- **状态徽章联动**：`GET /api/v1/status` 返回 `plugins.active_hooks`，控制台总览与广告拦截页顶部作用域栏展示活跃插件接管徽章，设备列表与设备详情页展示当前设备命中的插件接管状态（自动豁免 `direct_clean`、UU 共存与已暂停设备）。

### Web UI 登录态与第三方账号持久化契约

由于插件界面以同源 iframe 挂载于 `/api/v1/rpkg-ui/<id>/`，反向代理**刻意剥离入站 `Cookie` / `X-CSRF-Token` 与出站 `Set-Cookie`**：既防止路由器管理会话 Cookie 泄露给第三方插件后端，也避免多插件 Cookie 与主控会话冲突覆盖。需要登录态或第三方账号持久化的插件应采用以下三种受支持模式之一：

1. **后端持久化（推荐）**：登录凭据、Refresh Token 或会话文件由插件后端加密/受控保存于 `${RPKG_DATA_DIR}`（文件权限 `0600`），或通过 `ui-schema.json` 的 `secret: true` 字段录入（自动排除出便携 `.zteplus` 备份配方，绝不随明文导出）。前端无需二次 Cookie 登录，直接经 `/api/v1/rpkg-ui/<id>/` 调用受宿主管理会话保护的接口。
2. **`Authorization: Bearer` + 命名空间 `localStorage`**：确需前端维护会话状态时，由后端签发可吊销的 Bearer 令牌（反代原样透传 `Authorization` 请求头），前端按 `zteplus.plugin.<id>.*` 前缀命名空间读写 `localStorage`，防止不同插件间键名碰撞。
3. **直连未改动第三方 Cookie Web UI**：对于强依赖自身 Cookie 会话且不便改造前端的第三方应用，在 `manifest.json` 的 `network.lan_ports` 中声明对应 TCP 端口；宿主自动暴露 `direct_ui_url`（`http://<lan_ip>:<port><path>`），机主可从面板新窗口直接访问该独立 Origin 后台并完整保留其原生 Cookie 行为。

---

## 6. Lite 单槽子集（`cmd/zteplus-lite`）

面向 E2631 等无 `/Plugin` 软浮点 ARMv5 设备，复用同一 `.rpkg` 格式（`arch: "armv5"` 二进制，推荐 `-format tar -xz-entry` 控制包体；或 `arch: "any"` Shell 脚本）：
- 单槽承载 1 个服务，严守 `/status ≥ 2.50 MiB` 闪存底线与 4 MiB 上传上限；
- 支持 `arch: "any"` 脚本包、可选 `"stop"` 清理钩子、可选非 JSON `"config_file"` 原始配置编辑，以及在 Lite Web 界面直接在线创建/编辑脚本（`POST /api/slot/script`）；
- Lite 配置编辑器仅支持原始文本或 JSON（默认 `main.json`），不按 `ui-schema.json` 生成表单。
- 支持可选公钥核验、持久化 `data/` 目录、16 KiB 内存日志、上一版回退与工具箱 SSH 救援。Lite 无 cgroup 硬限，单槽接受 `1–32 MiB` 的 `memory_mb`，缺省或越界时使用 16 MiB。主进程 RSS 超过该值加 8 MiB 时，软看门狗会停止插件。
- 不承载多插件、MCP 或 `iptables REDIRECT` 网络钩子。

---

## 7. 打包、开发脚手架与独立校验工具链

### 开发者 CLI（`rpkg init` 与 `rpkg dev`）

`v2.1+` 新增两项零路由器本地开发子命令，无需准备真机即可完成项目创建、CSP 检查、SDK 联调与宿主能力桥测试：

```bash
cd src/zteplus

# 1. 一键生成可直接通过 lint 的插件脚手架（template: script | go | page | runtime）
go run ./cmd/rpkg init -template go -id my-tool -name "我的工具" -out /tmp/my-tool
# runtime 模板内嵌最小占位 .xz，无外部 xz 命令也可直接通过 rpkg lint

# 2. 启动本地模拟宿主控制台（默认 127.0.0.1:9098，可选 -theme light|dark）
go run ./cmd/rpkg dev -dir /tmp/my-tool -listen 127.0.0.1:9098 -theme light
```

`rpkg dev` 在本机提供与真机一致的宿主契约：`/api/v1/rpkg-sdk/{theme.css,bridge.js,context}`、强制 `script-src 'self'` CSP、静态目录/`auto_port`/`unix_socket` 反代、`64 KiB` 实时内存日志环，以及模拟 `$RPKG_HOST_API`（`notify`、`/v1/devices`、`/v1/network`、`/v1/events` SSE、`/v1/summary` 与 `/v1/plugins`）。

若开发免 Go 编译的社区轻量插件，可直接复制 [`plugins/lua-starter/`](../../plugins/lua-starter/)（`~4 KiB`，基于官方公共底座 `zteplus-box v2.6.0+` 的 Lua 5.1 安全沙箱）作为起手模板。

### 签名、打包与双端校验

```bash
# 打包、检查与验签（Go CLI）
cd src/zteplus
go run ./cmd/rpkg keygen -key /tmp/dev.key -pub /tmp/dev.pub
go run ./cmd/rpkg lint   -dir ../../plugins/home-note
go run ./cmd/rpkg pack   -dir ../../plugins/ddns-go -main /path/to/bin -key /tmp/dev.key -out /tmp/ddns-go.rpkg
go run ./cmd/rpkg verify -in /tmp/ddns-go.rpkg -pub /tmp/dev.pub

# 零 pip 依赖独立 Python 交叉核验（不解压、不执行）
python3 -I tools/verify_rpkg.py --in /tmp/ddns-go.rpkg --pub /tmp/dev.pub
python3 -I tools/verify_rpkg.py --in /tmp/ddns-go-v2.rpkg --pub /tmp/dev.pub --current /tmp/ddns-go.rpkg
```

---

## 8. 多调用共享运行时与开放社区统一底座（`zteplus-box` / `zteplus-compact`）

多个独立静态 Go 插件重复打包 Go `runtime` 与标准库，会同时放大闪存、`tmpfs` 解压缓存与每进程代码页内存。`v2.1+` 引入基于 `kind: "runtime"` 与 `entry_mode: "xz_runtime"` 的 **Multi-call 共享运行时**（保留独立进程、独立权限与独立 `cgroup` 边界；早期 7 插件 PoC 实测基准见 [`MULTICALL-PLUGIN-BOX-POC.md`](MULTICALL-PLUGIN-BOX-POC.md)，构建工具见 [`tools/multicall_box/README.md`](../../tools/multicall_box/README.md)），并进一步面向社区插件开放**免 Go 编译通用运行时底座**（原早期拆分实验包 `zteplus-runtime` 已合并归入 `zteplus-box`，避免普通用户误双装撑爆 256 MiB 紧凑机型 `16 MiB` `.exec-cache`）：

### 8.1 官方统一公共底座

| 底座包 | 形态与体积（ARM64 `.rpkg` / `xz`） | 内置能力 | 推荐场景 |
|---|---|---|---|
| [**`zteplus-box v2.6.0+`**](https://github.com/MiohalationM/zteplus-plugin-box) | `kind: "runtime"` · `~3.34 MiB`（`xz` `3.31 MiB` / `raw` `11.44 MiB`） | 全部 9 款官方插件核心 + 全部 8 个开放社区通用命令（`lua` / `httpd` / `proxy` / `qr` / `fetch` / `json` / `kv` / `notify`） | 唯一官方公共底座（**一次安装、官方与社区插件全员共用**；现有 `v2.2+` / `v2.3.5+` 面板原生支持一键自动链式安装与升级） |

- **闪存与内存收益**：官方插件合编并共用同一只读代码页后总闪存占用降低约 **`82%`**；Linux `smaps_rollup` 5 进程并发稳态实测总 `PSS` 从 `34.90 MiB` 降至 **`13.80 MiB`（`-60.5%`）**，可执行代码页 `Pss_File` 从 `29.10 MiB` 降至 **`6.81 MiB`（`-76.6%`）**。
- **`-shared.rpkg` 极薄插件壳**：官方轻量版仅携带 `manifest.json`、`bin/run.sh`、脚本与静态界面资产（典型约 `9–30 KiB`），按 `RPKG_DEP_BIN` → `RPKG_SHARED_BOX` → `RPKG_BUILTIN_BOX --applet` 顺序解析共享可执行文件，未命中时清晰提示或回退独立版。
- **`zteplus-compact` 小闪存单文件宿主**：通过 [`tools/multicall_box/build_box.py`](../../tools/multicall_box/build_box.py) `--compact-host-src` 在临时目录内将纯标准库 applet 编入主程序（5 个插件净增量仅 **`+213.5 KiB` `xz`**），宿主通过 `RPKG_BUILTIN_BOX` 注入自身路径并响应 `--applet [--list | --has <name> | <name> [args...]]`。

### 8.2 开放社区通用能力层（零 Go 编译 · 4–20 KiB 社区插件）

社区开发者无需向官方申请白名单收录，也不必为每个小工具单独打包 `~2 MiB` Go 运行时，只需声明 `arch: "any"` + `requires_pkg`（统一指向 `zteplus-box >= 2.6.0` 以获面板一键链式安装，仅用基础能力可写 `>= 2.5.0`），并在 `bin/run.sh` 同时探测 `$RPKG_DEP_BIN` 与 `$RPKG_SHARED_BOX`（见 [`plugins/lua-starter/`](../../plugins/lua-starter/)）：

1. **Layer 1 · 7 个零脚本微工具（纯 Shell / HTML / 光猫伴侣插件直接调用）**：
   - `httpd`：监听 `RPKG_ADMIN_SOCKET`（`0600`）或 `127.0.0.1:$RPKG_ADMIN_PORT`，托管静态页、`/health` 与 `/api/config` 原子 JSON 读写；
   - `proxy`：监听 `RPKG_ADMIN_SOCKET` 安全反向代理（仅限 RFC1918/CGNAT/ULA 私网，拨号前二次校验解析 IP 防 DNS Rebinding，剥离浏览器 `Cookie`/`X-CSRF-Token` 与上游 `Set-Cookie`，可选隔离内存 `CookieJar` 上限 64 条，硬拦截宿主 `:9099`、`$RPKG_HOST_API` 及 `/api/v1/mcp`、`/api/v1/ha` 路径穿越；响应超限返 `502` 或中止分块流，绝不静默截断；可选显式 `--websocket` 透传，默认关闭、每进程最多 2 条并发、握手 10s / 空闲 120s / 最大存活 30min）；
   - `qr`：纯 Go ISO/IEC 18004 二维码生成器（V1–V10，最长 271 字节，支持原始 SVG 与 CSP 安全 `-data-uri`）；
   - `fetch`：内置系统 CA、冷启动本机 DNS（`127.0.0.1:$RPKG_DNS_PORT|1054`）回退、代理环境变量与 `4 MiB` 上限的 HTTPS 客户端（禁止直连 `$RPKG_HOST_API` / `$RPKG_NOTIFY_URL` 回环端口）；
   - `json`：JSON 查询 / 改写 / 删除 / 格式化（替代 `jq`）；
   - `kv`：限域 `${RPKG_DATA_DIR}/kv.json` 的原子 `0600` 键值存储（含空间底线校验）；
   - `notify`：一行调用宿主通知中心（`POST /notify`）或上报内存状态摘要。
2. **Layer 2 · 安全沙箱 Lua 5.1 引擎（`lua <entry.lua>`，基于纯 Go `gopher-lua`）**：
   - 暴露内置全局对象 **`zte`**（内置运行时 `v1.1.0`）：
     - `zte.http`（`serve_admin`［支持 Go 层 `proxies` 前缀反代（含可选 `websocket = true`）、`sse` 管理端广播路由（20s 心跳、最多 4 客户端第 5 个返 503、队列深 1 保最新快照、单条 ≤ 4 KiB）、`uploads` 32 KiB 固定缓冲流式大文件上传（multipart 上限 32 part 且失败清理残留、空间不足返 507），以及 `file_data`/`file_usb`/`file_runtime`/`file_pkg` 下载（文件内容不进 Lua，原生支持 `Range` 断点续传）］/`set_proxy`/`sse_publish`/`sse_clients`/`serve_lan`/`fetch`［复用引擎级 `http.Transport`］）；
     - `zte.host`（`devices` / `network` / `plugins` / `traffic` / `traffic_devices` / `dns` / `system` / `on_event` SSE 订阅［最后一个监听器退订即刻断流］/ `notify` / `summary`［支持最多 6 组指标］）；
     - `zte.net`（`dial_tcp` / `probe_tcp`［1–16 目标 4 并发］/ `resolve`［`A`/`AAAA`/`CNAME`/`TXT`，自动 `:1054` 回退］/ `wol` / `tls_info`）；
     - `zte.qr`（`svg` / `data_uri`）；
     - `zte.fs`（持久化 `*_data` / `read_pkg`、USB 隔离 `usb_available`/`*_usb`［`≥ 64 MiB` 底线］、内存易失 `runtime_available`/`*_runtime`［`≥ 8 MiB` 底线，零闪存磨损］）；
     - `zte.kv`（`get` / `set` / `del` / `all`）、`zte.json`（`encode` / `decode`）、`zte.crypto`（`sha256` / `md5` / `hmac_sha256` / `hmac_sha1` / `base64_encode` / `base64_decode` / `random_hex` / `totp` / `totp_verify`）、`zte.util`（`url_encode` / `url_decode` / `html_escape` / `gzip_encode` / `gzip_decode`）、`zte.timer`（`every` / `after`，上限 16 个）、`zte.env`（白名单 `RPKG_*` 含 `RPKG_USB_AVAILABLE`）与限域 `require("mod")`（仅允许加载 `${RPKG_PKG_DIR}` 内 `.lua` 模块）。
   - **安全与资源边界**：默认移除 `io`、`debug`、`package`、`dofile`、`loadfile`、`load`、`loadstring`、`os.execute`、`os.remove`、`os.rename`、`os.getenv`、`os.exit`（保留安全的 `os.time` / `date` / `clock` / `difftime`）；`zte.fs` / `zte.kv` 与流式上传下载全部通过 Go `os.Root` 强限域并在写入前校验 `/Plugin ≥ 2.5 MiB`（USB `≥ 64 MiB`、tmpfs `≥ 8 MiB`）空间底线；`zte.host` 严格直连回环并受 `manifest.host_api` 权限约束、不向 Lua 明文暴露 `RPKG_HOST_TOKEN`；反代（含 WebSocket）、管理端 SSE 与大文件流式传输在 Go 层执行不阻塞 Lua 单事件循环，每次 Lua 回调带独立超时上下文（死循环自动中止），默认设置 `GOMEMLIMIT=22MiB`、`GOMAXPROCS=1`。

---

## 9. RPKG v1.2 扩展（`v2.2.0`：回滚清理、依赖链与单端口泛域名入口）

### 9.1 `plugins:read` 与单端口泛域名入口（Wildcard Ingress）

- 网关型插件（如 [`zteplus-plugin-ssh-tunnel`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) `v1.1.0`，需 `min_host_version: "2.2.0"`）声明 `host_api: ["plugins:read"]`，通过 `GET $RPKG_HOST_API/v1/plugins` 读取已安装插件的脱敏只读拓扑（`id`、`name`、`kind`、`running`、`state`、`web_ui_path`、`direct_ui_url`、`active_admin_port`、`lan_ports`），绝不触碰配置、密钥或令牌。
- 机主显式勾选允许暴露的服务后，插件仅开启 **1 个** SSH 反向监听端口接收 `*.<base_domain>` 流量，并按严格 `Host` 规则分流：
  - 精确匹配已启用的 `<subdomain>.<base_domain>`，未知子域名一律返回 `404 Not Found`（绝不自动暴露未勾选插件）；
  - 校验并拦截 `/api/v1/mcp`、`/api/v1/ha`（含 `..` 路径穿越）及可选内置 TOTP 2FA 门禁，透传 HTTP / WebSocket / SSE。

### 9.2 回滚备份清理与 `Item.prev_bytes`

- `rpkghost.Item` 新增 `prev_bytes`（`int64`，`omitempty`，统计插件所在卷的 `pkg.prev` 与相关回滚备份可回收字节数；USB 卷通过 `os.Root` 严格限制在隔离目录内）与 `internal_prev_bytes`（`int64`，`omitempty`，当插件位于 USB 卷时单独标出内置 `/Plugin` 上的 `config.prev` 与 `values.json.prev` 可回收字节数）。
- 新增 `DELETE /api/v1/rpkg/{id}/rollback`（需写鉴权）：
  - 安全移除回滚备份文件并清空回滚元数据后持久化注册表；
  - 幂等设计（无回滚包时返回 `freed_bytes: 0`，插件不存在返回 `404`）；
  - 响应体：`{"ok": true, "id": "<id>", "freed_bytes": <int64>, "item": { ... }}`。
- 控制台在安装空间不足时直接于报错下方展示原位清理面板，联动主程序旧版备份清理（`DELETE /api/v1/system/update/backup`）与插件回滚备份清理，完成后支持立即重试安装。

### 9.3 结构化 `runtime_outdated` / `runtime_unavailable` 409 与链式安装/升级

- 当 `requires_pkg` 缺失、版本低于 `min_version` 或所在卷暂不可用时，`POST /api/v1/rpkg/install` 与 `POST /api/v1/rpkg/market`（请求体 `{"repo": "<owner>/<repo>", "package": <asset_id>, "key": <key_id>, "install": true, "op_id": "<op_id>", "storage": "internal"|"usb"}`）返回 HTTP `409 Conflict` JSON；缺失或过旧返回 `"error": "runtime_outdated"`，USB 卷已拔出或插件被隔离则返回 `"error": "runtime_unavailable"`（切勿误引导用户升级公共组件）：

```json
{
  "error": "runtime_outdated",
  "reason": "outdated",
  "message": "需要官方公共组件 zteplus-box >= 2.3.0",
  "required_id": "zteplus-box",
  "required_min_version": "2.3.0",
  "installed_version": "2.2.0",
  "required_repo": "MiohalationM/zteplus-plugin-box"
}
```

  （`reason` 取值为 `"missing"` / `"outdated"` / `"usb_detached"` / `"quarantined"`。）

- 市场 Release 查询（`POST /api/v1/rpkg/market`，请求体 `{"repo": "<owner>/<repo>", "include_repo": true}`，`refresh` 可选）增量补充可选字段：`shared_runtime_repo`、`shared_package_id`、`standalone_package_id`、`installed_runtime_versions`（完全向后兼容 `recommended_package_id`）。宿主校验层对任意 `requires_pkg` 通用生效；控制台当前在 `required_id == "zteplus-box"` 且 `required_repo == "MiohalationM/zteplus-plugin-box"` 的 `"runtime_outdated"` 场景提供两步链式安装/升级（「先装/升官方公共组件 → 再装轻量版插件」），并在无依赖残留时提示可选清理孤立公共组件。社区免编译轻量插件统一在 `requires_pkg` 声明 `zteplus-box (>= 2.6.0)`（仅用基础能力可填 `>= 2.5.0`）即可获得开箱一键联动体验。

### 9.4 备份配方与自动更新的公共组件优先排序

- **便携备份配方（`PluginRecipe`）**：导出以及读取持久化待恢复配方（含 `v2.1.0` 生成的旧备份）时，均按 `kind == "runtime"` 优先、同级按 `id` 字典序排列，确保先恢复官方公共组件再恢复依赖插件。
- **自动更新检查**：市场更新目标（`UpdateTarget.IsRuntime`）同样将公共组件排在首位，先升级基座运行时再更新轻量版插件，避免依赖版本错配。

### 9.5 HTTPS 反代同源校验与冷启动回环 DNS 回退

- `/api/v1/rpkg-ui/<id>/` 写请求继续强制要求非空 `Origin`，但通过 `sameOrigin(origin, r.Host)` 同时接受匹配 `r.Host` 的 `http://` 与 `https://` 请求，兼容 Cloudflare / Nginx TLS 反向代理部署，并继续拒绝空 `Origin` 与跨源写请求。
- 插件出站解析域名时，在冷启动 `/etc/resolv.conf` 仍指向 `[::1]:53`（`connection refused`）的情况下，建议回退至 `127.0.0.1:$RPKG_DNS_PORT`（默认 `1054`）执行限时查询，详见 [`skills/zteplus-plugin-adapt/SKILL.md`](../../skills/zteplus-plugin-adapt/SKILL.md)。
