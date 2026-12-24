---
name: zteplus-plugin-adapt
description: 将已有静态二进制或自定义常驻服务、页面封装为 ZTEPlus RPKG v1 (.rpkg) 插件，配置表单/模板、原生 DNS 或 REDIRECT 网络接入、Web 后台反代与离线验证。适用于插件开发者与社区移植。
---

# ZTEPlus `.rpkg` 插件适配指南

在 ZTEPlus 仓库根目录工作，遵守 [AGENTS.md](../../AGENTS.md)。公开仓库、示例与测试只放通用合规代码与合成数据，绝不提交真实凭据、私有配置或第三方闭源二进制。

完整规范见 [RPKG v1 契约](../../docs/design/RPKG-V1.md) 与 [插件目录说明](../../plugins/README.md)。

---

## 1. 选型与快速分诊

| 目标形态 | 参考示例 | 关键清单字段 |
|---|---|---|
| 官方纯 Go 零依赖完整插件（含原生界面） | [zteplus-plugin-lan-speed](https://github.com/MiohalationM/zteplus-plugin-lan-speed)、[zteplus-plugin-ddns](https://github.com/MiohalationM/zteplus-plugin-ddns) | `bin/<id>.xz` + `bin/run.sh`（`-format tar`、`xz --lzma2=dict=2MiB`）、`web_ui.port` + `ui-starter` SDK、`actions`、`mcp.expose_status` |
| 特权只读观测 / 抓包诊断插件（纯 Go 零依赖） | [zteplus-plugin-net-capture](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `privileged: true` + `AF_PACKET`/BPF、`memory_mb: 64` + `cpu_affinity: non_cpu0`、解压到 `${RPKG_RUNTIME_DIR}/cache/`、纯内存零闪存写入 |
| 特权 `tc` / `mangle` 智能流控插件（纯 Go 零依赖） | [zteplus-plugin-smart-qos](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `privileged: true` + `stop` 清理钩子、仅写 `mangle FORWARD` 最高字节 `0xff000000` 避开 CSP/ZTEPlus 标记、纯 Go Netlink `fq_codel` 挂载与回退 |
| 特权 TUN 回家 / 异地组网插件 | [zteplus-plugin-wireguard](https://github.com/MiohalationM/zteplus-plugin-wireguard)、[zteplus-plugin-tailscale](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `privileged: true` + `network.net_up`/`net_down`、独立仓库与 `go.mod`（不污染宿主 `src/zteplus/go.mod`）、接口级转发保护 FFE |
| 纯静态页面（零进程） | [home-note](../../plugins/home-note/README.md) | `kind: "page"`, `arch: "any"`, `web_ui.static_dir` |
| 原生风格无框架界面模板 | [ui-starter](../../plugins/ui-starter/README.md) | `/api/v1/rpkg-sdk/theme.css` + `bridge.js`（亮暗主题同步、无缝画布、自动高度） |
| 现成静态二进制 + 原生配置文件 | [ddns-go](../../plugins/ddns-go/README.md) | `entry`, `ui-schema.json` + `templates/` 或 `config_files`, `web_ui.port` |
| 按需局域网诊断服务 | [iperf3](../../plugins/iperf3/README.md) | `restart: "never"`, `network.lan_ports` |
| 原生 DNS 接管插件（`dns_port`） | [zteplus-plugin-home-dns](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `network.dns_port`（UDP+TCP）、优先复用宿主 `RPKG_UPSTREAM_DNS`（`v2.0.1+`）防环路、分设备/全屋作用域与异常毫秒回落 |
| 透明网络 / 高级转发服务 | 见第 2 节 | `network.dns_port`、`network.redirect_tcp_port`/`redirect_udp_port` + 可选 `network.redirect_cidrs`（保留非目标流量 FFE 硬件直通），或 `privileged: true` + `net_up`/`net_down` |

---

## 2. 运行时与网络能力要点

1. **零牢笼与热加载运行**：宿主不做空 `chroot`，插件安装、更新、启停、配置保存与卸载均**热加载生效、绝不重启路由器或 ZTEPlus 面板**；进程可直接读取 `/etc/ssl/certs`、`/etc/resolv.conf`，`stdout`/`stderr` 自动进 64 KiB（Lite 16 KiB）内存日志环。
2. **配置机制与初始种子（可并用）**：
   - `ui-schema.json` + `templates/<file>`：自动生成配置表单并写出 `${RPKG_CONFIG_DIR}/main.json`，启动前用宿主**零 `reflect` 轻量模板引擎**（`src/zteplus/internal/rpkg/template.go`，非完整 Go `text/template`）将 `templates/` 渲染到 `${RPKG_CONFIG_DIR}/`（自动剥离 `.tmpl` 后缀，内容无变化时跳过落盘）：
     - 支持 `{{ .key }}`（仅顶层扁平键，缺失/`nil` 为空串）、`{{ if .key }}...{{ else }}...{{ end }}` 与 `{{ if not .key }}...{{ end }}`（可嵌套）、`{{ default "回退值" .key }}`、`json` / `yamlQuote`（前缀或管道如 `{{ .key | json }}`、`{{ .key | yamlQuote }}`）；
     - **不支持** `{{- ... -}}` 去空白、`range`、`with`、`else if`、嵌套字段（`.a.b`）及自定义函数。
   - `config_files` + `defaults/<file>`：允许用户在面板直接编辑原始 `YAML` / `JSON` / `TOML` 文件（存放在 `${RPKG_CONFIG_DIR}/`）；首次安装时若目标文件尚不存在，优先使用 `config_files[].default`，其次自动从包内 `defaults/<file>` 复制初始配置（升级时保留用户修改）。
3. **生命周期钩子、`unless-stopped` 自启与双核调度**：
   - **`unless-stopped` 开机自启**：启动插件自动开启 `autostart: true`，手动停止自动设为 `autostart: false`；在配置弹窗点击「保存并启动」时会保留用户显式关闭的 `autostart: false`，不强行覆盖。
   - `stop` 清理钩子：声明可选 `stop` 脚本（如 `scripts/down.sh`）；在手动停止与进程崩溃清理两种场景下均会以 5 秒超时执行，输出记录至内存日志环。
   - `cpu_affinity`：支持 `auto`（默认全核）、`non_cpu0` 或指定核编号 `0..15`；在中兴双核路由器（如 BE5100）上设为 `non_cpu0` 时，宿主会通过原子 `StartPinned` 将插件绑定到非 CPU0（CPU1），避开 CPU0 的 `NET_RX` 软中断竞争。
4. **脚本服务接口（API）**：轻量 Shell 常驻服务除 `.rpkg` 打包外，也可通过宿主机 API 创建/维护（完整版 `POST /api/v1/rpkg/script`，Lite 单槽 `POST /api/slot/script`），支持维护 `run.sh`、可选 `stop.sh`、原始配置文件、`memory_mb` 与（完整版）`cpu_affinity`。
5. **原生可组合网络层与紧闪存保护**：
   - **零摩擦原子默认接入**：首次安装声明 `dns_port` / `redirect_*_port` 的网络插件时，若当前无其他活跃插件占用对应能力，宿主自动将其默认设为全屋局域网（`lan`，自动跳过豁免与 `direct_clean` 设备）；若任一能力已被其他活跃插件占用，双项均安全默认为 `off`。
   - `network.dns_port`：插件监听 `127.0.0.1:<port>` 提供标准 UDP/TCP DNS；支持 `lan` / `devices` 范围，异常毫秒级自动回落 ZTEPlus DNS。**复用宿主加密上游（ZTEPlus `v2.0.1+`）**：宿主自动通过环境变量 `RPKG_UPSTREAM_DNS` 注入仅绑定 `127.0.0.1` 的无环路回环解析入口（跳过插件转发与广告拦截、直接复用面板测速优选后的 DoT/DoH 上游与共享 LRU 缓存）；DNS 插件应优先解析并校验该回环地址（端口非 0 且不等于自身 `dns_port` 与 `${RPKG_DNS_PORT}`），未设置时优雅回退自定义/公共上游以兼容旧版 `v2.0.0`（参考 [zteplus-plugin-home-dns](https://github.com/MiohalationM/zteplus-plugin-home-dns)）。
   - `network.redirect_tcp_port` / `redirect_udp_port`（与可选 `network.redirect_cidrs`）：宿主自动在 `iptables -t nat` 建 `ZTEPLUS_PLUG_<ID>` 链直转插件端口（标准 `SO_ORIGINAL_DST`），支持与 `dns_port` **同时开启并随自启恢复**；缺 `ip6table_nat` 时自动优雅降级不影响 IPv4。**按目标网段接管（ZTEPlus `v2.0.1+`）**：可在 `manifest.json` 声明可选 `network.redirect_cidrs`（最多 16 个合法非 `/0` IPv4/IPv6 CIDR，如特定虚拟网段或内网服务网段），宿主仅对匹配的目标网段生成 `-d <cidr> -j REDIRECT`，其余局域网直连流量跳过规则链、完整保留原厂 FFE/NPU 硬件加速直通（未声明时保持全部非豁免目标流量接管）。
   - `privileged: true` + `network.net_up` / `net_down`：需要 TUN 网卡、异地组网或自定义策略路由时显式声明；**严禁修改全局 `/proc/sys/net/ipv4/ip_forward`**（中兴路由器保持全局 `ip_forward=0` 以维持 FFE/NPU 硬件加速），仅按接口开启 `/proc/sys/net/ipv4/conf/<tun>/forwarding=1`、`rp_filter=0` 与 `conf/br0/forwarding=1`（并通过 `${RPKG_RUNTIME_DIR}/br0-fwd.owned` 标记在 `net_down` 还原）；防火墙链须以 `ZTEPLUS_PLUG_<ID>_*` 命名且兼容老内核 `iptables 1.4.13`（用 `-m state --state RELATED,ESTABLISHED`，勿用 `-m conntrack` / `-w` / `--comment`）；停止或卸载时宿主会执行 `net_down` 并扫清所有 `ZTEPLUS_PLUG_*` 链。
   - **监听、闪存底线与紧闪存原地升级**：供局域网设备访问的监听请绑定 `${RPKG_LAN_IP}`（而非仅 `127.0.0.1`）；可再生缓存、规则包、临时工作目录与下载中间文件务必放 `${RPKG_RUNTIME_DIR}`（`tmpfs` 内存盘，大体积可再生缓存建议统一放 `${RPKG_RUNTIME_DIR}/cache`：停机后可保留加速重启，且宿主在 OTA 升级空间不足时会自动回收已停插件的 `cache/`），持久化写入 `${RPKG_DATA_DIR}` 必须严守 `/Plugin ≥ 2.5 MiB` 余量底线。使用 `xz` 压缩内嵌二进制并在 `run.sh` 解压到 `${RPKG_RUNTIME_DIR}` 时，务必指定 `xz -9e --lzma2=dict=2MiB --check=crc32`（避免默认 64 MiB 字典在 24–32 MiB `cgroup` 中触发解压 OOM）。当 `/Plugin` 不足双槽空间时，宿主会自动在 `tmpfs` 完成 `pkg/` + `config/` + `values.json` 全量内存备份后再执行原地升级，新版本启动失败自动恢复旧版。
6. **原生风格 Web UI SDK 与同源反代**：
   - 声明 `web_ui.port`（HTTP 后台）或 `web_ui.static_dir`（静态页）即可经 `/api/v1/rpkg-ui/<id>/` 挂载进 ZTEPlus 面板（同源 `SAMEORIGIN` iframe，自动剔除 `Cookie`/`X-CSRF-Token`/`Set-Cookie` 并改写 `Origin`/`Location`；`mount` 支持 `panel`、`menu`、`standalone`）。
   - **局域网直连门禁**：仅当 `network.lan_ports` 显式声明了 `web_ui.port` 时，宿主才会暴露 `direct_ui_url` 新窗口直连入口；未声明时仅允许通过宿主反代访问，避免出现无法直连的死按钮。
   - **2 行接入官方界面 SDK**（详见 [plugins/ui-starter](../../plugins/ui-starter/README.md)）：在插件 `index.html` 引入 `<link rel="stylesheet" href="/api/v1/rpkg-sdk/theme.css">` 与 `<script src="/api/v1/rpkg-sdk/bridge.js" defer></script>`（脚本独立文件，满足 `script-src 'self'` CSP），即可零框架获得原生亮暗色同步、无双滚动条无缝 iframe 画布与 `window.ZTEPlusSDK.api()`。
7. **只读 MCP、通知桥与自定义图标**：
   - 声明 `mcp.expose_status: true` 的插件首次安装默认开启只读 MCP（仍受全局 AI 开关与单插件开关控制，升级保留用户选择）；开启后暴露只读工具 `plugin_status_<id>(include_logs)`（ID 中的 `-` 转为 `_`）与诊断提示模板 `diagnose-plugin`。
   - **复用宿主通知中心（ZTEPlus `v2.0.2+`）**：宿主自动注入仅本机可达的 `RPKG_NOTIFY_URL` 与每实例随机 `RPKG_NOTIFY_TOKEN`（停止后自动吊销）。插件只需在需要告警/状态通知时 `POST $RPKG_NOTIFY_URL`（带 `Authorization: Bearer $RPKG_NOTIFY_TOKEN`，JSON 正文 `{"title":"...","message":"...","level":"info|warn|error","key":"..."}`），即可直接复用路由器统一配置的 Bark / Telegram / PushPlus / Server酱 / Webhook 渠道（未设置环境变量时静默跳过以兼容旧版宿主）。实操要点：**只在真实状态跃迁时发送**（例如 IP 变更、首次失败、离线与恢复，避免轮询刷屏或用户手动启停误报）；发 HTTP 请求前**先释放内存锁**、设置 `5–8s` 超时并禁用代理（`Transport: &http.Transport{Proxy: nil}`，避免环境变量 `HTTP_PROXY` 拦截 `127.0.0.1`）。参考官方实现：[zteplus-plugin-ddns](https://github.com/MiohalationM/zteplus-plugin-ddns)（事件驱动）与 [zteplus-plugin-tailscale](https://github.com/MiohalationM/zteplus-plugin-tailscale)（状态跃迁监听）。
   - 可选在 `manifest.json` 声明 `"icon": "assets/icon.svg"`（支持 `.png` / `.webp` / `.jpg` / `.jpeg` / `.svg`，≤ `64 KiB`）；未声明时使用默认图标，机主也可在面板插件配置页自行上传或恢复自定义图标。
8. **Lite 单槽约束**：目标 `armv5` 必须为静态 EABI5 软浮点（无 VFP/NEON、无动态链接库），包体 ≤ 4 MiB、展开 ≤ 8 MiB、内存 ≤ 32 MiB，推荐打包参数 `-format tar -xz-entry`；纯脚本服务也支持 `arch: "any"` 或直接通过 `POST /api/slot/script` 在线创建。

---

## 3. 打包与双端离线校验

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

---

## 4. 上架社区插件市场（去中心化 · 免审核）

ZTEPlus 面板「插件 → 探索市场」直接通过 GitHub 搜索 `topic:zteplus-plugin archived:false` 发现公开仓库并读取 `/releases/latest`，无需官方审核或入库主仓库（本地私有包也可不打 Topic、不签名直接上传 `.rpkg` 导入）。

1. **独立公开仓库**：每个插件使用**单独一个公开且未归档的 GitHub 仓库**（单仓混放多个插件会触发自动分发歧义保护），填写简短清晰的仓库 `Description`（市场卡片直接展示），并添加发现 Topic **`zteplus-plugin`** 以及推荐 **7 选 1** 的标准分类 Topic **`zteplus-cat-*`**（必要时叠加可选硬件能力 Topic）。

   **标准分类 Topics（7 选 1 · 长期固定）**

   | Topic | 中文分类 | 适用范围 |
   |---|---|---|
   | `zteplus-cat-network` | **网络与互联** | WireGuard、Tailscale、DDNS、智能流控、内网穿透、组网与流量转发等 |
   | `zteplus-cat-dns` | **DNS 与过滤** | 内网域名解析、加密 DNS、广告/追踪过滤、自定义解析等 |
   | `zteplus-cat-security` | **安全与管控** | 家长控制/上网时段管控、设备隔离、防火墙审计、ACME 证书管理等 |
   | `zteplus-cat-monitor` | **监控与诊断** | 全屋抓包、内网测速、流量/延迟监控、诊断与指标采集等 |
   | `zteplus-cat-smarthome` | **智能家居与通知** | 米家、Home Assistant、MQTT、在离家联动、消息推送、WOL 等 |
   | `zteplus-cat-storage` | **存储与下载** | USB 挂载、SMB/WebDAV/文件索引、轻下载、文件同步与备份等；面向带 USB 接口机型预留 |
   | `zteplus-cat-tools` | **实用工具** | 纯前端页面插件、快捷脚本、终端工具、通用小组件等；未命中前 6 类时默认归入 |

   **可选硬件能力 Topics**

   | Topic | 说明 |
   |---|---|
   | `zteplus-lite` | 明确提供 `armv5` 或 `any` 构建并兼容 `ZTEPlus-Lite` 单槽机型（如 E2631 Lite），市场卡片自动展示「兼容 Lite」微标 |
   | `zteplus-usb` | 依赖外接 USB 存储扩展（如 BE7200 Pro+ 等带 USB 接口机型），市场卡片与安装详情自动展示「需 USB 存储」提示，避免无 USB 机型误装 |

   - **分类优先级与回退**：标准 `zteplus-cat-*` Topic 优先级最高（建议每仓仅选 1 个）；未打 `zteplus-cat-*` 的历史仓库会自动按常见关键词回退分类，未命中前 6 类时默认归入 `zteplus-cat-tools`（实用工具）。
   - **空分类自动隐藏**：控制台仅展示当前已有匹配插件的分类 Tab；社区发布对应新分类插件后，分类 Tab 会自动出现，无需升级路由器固件或 ZTEPlus 面板。
   - **标签自动降噪**：市场会自动剔除通用噪声标签（如 `zteplus-plugin`、`zteplus-cat-*`、`zteplus`、`router`、`golang` 等），卡片仅呈现中文分类标签、可选硬件微标（如「兼容 Lite」「需 USB 存储」）以及最多 2 个精炼功能标签。
   - **USB 外部存储预留约束**：`zteplus-cat-storage` 与 `zteplus-usb` 面向带 USB 接口机型预留；严禁将大体积下载文件、媒体或索引数据写入路由器内置 `/Plugin` 闪存（必须严守 `/Plugin ≥ 2.5 MiB` 剩余空间底线）。
2. **正式 Release 与附件命名**：
   - 必须发布**正式 Release**（切勿勾选 `Draft` 或 `Pre-release`，市场只读取 `/releases/latest`）；
   - 按目标平台命名 `.rpkg` 附件（同仓多变体必须保持同一 `manifest.id`，供 ZTEPlus 按本机架构与 `/Plugin` 剩余空间自动匹配）：
     - `<id>-arm64.rpkg`（ARM64 完整版）
     - `<id>-arm64-slim.rpkg`（ARM64 精简版，紧凑闪存机型自动优先选用）
     - `<id>-armv5.rpkg`（Lite ARMv5 单槽版）
     - `<id>-any.rpkg`（纯脚本或静态页，`arch: "any"`）
   - 签名发布时在 Release 中附带 **1 个** `.pub` 公钥文件（≤ `256 B`，仅有 1 个 `.pub` 时面板会自动选中验签），并建议附带 `SHA256SUMS.txt`；未签名包可省略 `.pub`。**切勿把 `.key` 私钥提交到仓库。**
3. **一键上架与后续发版更新**：
   - 首次上架：
     ```sh
     # 1. 设置仓库简介并打上市场发现与标准分类 Topic（仅需一次）
     gh repo edit <owner>/<repo> --description "一句话说明插件功能" \
       --add-topic zteplus-plugin --add-topic zteplus-cat-<分类>
     # 可选：按实际兼容性追加硬件能力 Topic
     # gh repo edit <owner>/<repo> --add-topic zteplus-lite   # 提供 armv5/any 且兼容 ZTEPlus-Lite 单槽机型
     # gh repo edit <owner>/<repo> --add-topic zteplus-usb    # 依赖外接 USB 存储扩展（如 BE7200 Pro+）

     # 2. 打 tag 并发布正式 Latest Release
     git tag -a v1.0.0 -m "v1.0.0" && git push origin v1.0.0
     shasum -a 256 <id>-arm64.rpkg publisher.pub > SHA256SUMS.txt
     gh release create v1.0.0 --title "v1.0.0" --notes "首个可用版本" \
       <id>-arm64.rpkg publisher.pub SHA256SUMS.txt
     ```
   - 后续升级：修改 `manifest.json` 中的 `version` 并**严格递增 `revision`**（如 `1 → 2`），用同一把发布私钥签名后发布新的正式 Release，已通过市场安装的路由器会自动收到更新提示并一键热升级。

---

## 5. 交付自检清单

- [ ] `manifest.json` 的 `id`、`arch`、`kind`、`entry`、`memory_mb` 与目标二进制 ELF 架构一致；
- [ ] `rpkg verify` 与 `tools/verify_rpkg.py` 均通过；
- [ ] 进程响应 `SIGTERM` 干净退出，必要时声明 `stop` 清理钩子；不向闪存高频写日志或缓存（日志走 stdout/stderr，临时文件与缓存放 `${RPKG_RUNTIME_DIR}`，持久化状态才放 `${RPKG_DATA_DIR}`）；
- [ ] 需要局域网访问的监听绑定 `${RPKG_LAN_IP}`；双核路由器上高开销服务已按需评估 `cpu_affinity: "non_cpu0"`；
- [ ] 如使用网络钩子，已验证停用/卸载后无残留规则且豁免设备保持直连；
- [ ] 如接入宿主通知（`RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN`），仅在真实状态跃迁时触发防刷屏，请求直连回环（禁代理、短超时、不持锁），且未设置环境变量时静默降级；
- [ ] 如提供 Web 界面，已接入 `/api/v1/rpkg-sdk/theme.css` 与 `bridge.js`（或独立兼容 `SAMEORIGIN` + `script-src 'self'` CSP），且仅在端口监听局域网时于 `network.lan_ports` 声明 `web_ui.port`；
- [ ] 如上架 GitHub 社区市场，已按第 4 节使用独立公开仓库、填好 `Description`、打上 `zteplus-plugin` 与 7 选 1 的 `zteplus-cat-*` 分类 Topic（如适用已追加 `zteplus-lite` / `zteplus-usb`）、发布非 Draft/Pre-release 的正式 Release（仅附 1 个 `.pub` 公钥），升级版本已递增 `revision` 且未提交 `.key` 私钥；若涉及存储/下载类功能，未向内置 `/Plugin` 写入大文件且保留 `/Plugin ≥ 2.5 MiB` 余量。
