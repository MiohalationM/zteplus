# ZTEPlus 插件生态与 `.rpkg` 打包指南

ZTEPlus 2.0 的 `.rpkg`（Router Package）坚持**“宿主提供通用能力、开发者决定功能实现、用户自主选择安装”**的实用设计：
- **标准压缩包**：支持 `.tar.gz`（默认）、`.tar`（推荐配合 `xz -9e --lzma2=dict=2MiB --check=crc32` 压缩内嵌二进制）或 `.tar.xz`，`manifest.json` 放根目录。
- **零胶水运行**：直接运行原生 Linux 静态二进制或 `#!/bin/sh` 脚本，无空 `chroot` 牢笼，可直接访问 `/etc/ssl/certs`、`/etc/resolv.conf`、持久可写 `${RPKG_DATA_DIR}`，stdout/stderr 实时进入面板 64 KiB 内存日志。
- **可选签名**：官方与社区仓库可附带 Ed25519 签名（`signature.sig` + `.pub`）；个人本地自制包不签名也可直接导入安装。
- **原生网络组合层**：同一插件可同时声明 `network.dns_port`（原生 UDP/TCP DNS 转发，ZTEPlus `v2.0.1+` 自动注入无环路 `RPKG_UPSTREAM_DNS` 复用宿主加密上游与缓存，异常毫秒回落）与 `network.redirect_tcp_port` / `redirect_udp_port`（内核 `iptables -t nat` 专属 `ZTEPLUS_PLUG_<ID>` 链 `REDIRECT`，支持可选 `network.redirect_cidrs` 按网段接管并保留非目标流量 FFE 硬件直通，重启随自启自动恢复）；高级组网场景可声明 `privileged: true` + `net_up`/`net_down` 钩子（接口级转发保护原厂 FFE 硬件加速）。
- **原生界面 SDK、宿主能力桥与按机型自动分发**：支持 `ui-schema.json` + 模板、`config_files` 原始配置编辑，以及 2 行接入 `/api/v1/rpkg-sdk/theme.css` + `bridge.js`（含 `ZTEPlusSDK.context()` 与 `ZTEPlusSDK.toast()`）的原生亮暗色 Web 界面；`v2.0.2+` 自动注入 `RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN`，`v2.1+` 扩展为按 `manifest.host_api` 权限令牌强校验的宿主能力桥（`RPKG_HOST_API` / `RPKG_HOST_TOKEN`，涵盖通知、在线设备、网络快照、SSE 事件、`/v1/summary` 内存摘要与 `v2.2 / RPKG v1.2` 新增只读拓扑 `plugins:read`）；社区市场与自动更新按路由器架构、已装官方公共组件（`zteplus-box` / 内建 `builtin_applets`）及目标存储（`/Plugin` 或已绑定 USB 外置卷）余量自动匹配最优版本。
- **官方与社区统一公共底座（`v2.1+`）**：官方唯一统一公共组件 [**`zteplus-box v2.6.0+`**](https://github.com/MiohalationM/zteplus-plugin-box)（`~3.34 MiB`，一次安装供 9 款官方插件与全部社区轻量插件共用）内置安全沙箱 Lua 5.1 引擎（`lua`）及 `httpd` / `proxy` / `qr` / `fetch` / `json` / `kv` / `notify` 7 项微工具（含 Go 层安全反代与受控 WebSocket、管理端 SSE 推送、32 KiB 固定缓冲流式上传与 Range 下载、轻量网络探活/WOL/TLS、USB/tmpfs 隔离存储、TOTP/gzip 与宿主只读桥/SSE），绝大多数社区插件免 Go 编译即可做到 **`4–20 KiB`**；官方插件总闪存占用降低约 **`82%`**、并发物理内存 `PSS` 降低 **`60.5%`**。完整实测见 [`MULTICALL-PLUGIN-BOX-POC.md`](../docs/design/MULTICALL-PLUGIN-BOX-POC.md)。

---

## 一、官方正式插件（9 款 + 官方统一公共底座 · 独立公开仓库 · 已上架插件市场）

官方 9 款正式插件与官方公共组件底座均维护在各自的独立公开 GitHub 仓库中（独立 CI、源码、详细文档、Ed25519 签名 Release 与 `zteplus-plugin` Topic），与主仓 `src/zteplus/go.mod` 完全解耦：

| 官方插件仓库 | 分类 Topic | 定位与形态 | 适用平台 | 轻量版体积 | 说明 |
|---|---|---|---|---|---|
| [zteplus-plugin-box](https://github.com/MiohalationM/zteplus-plugin-box) | `zteplus-cat-tools`（实用工具） | 官方 9 合 1 + 社区统一底座（`kind: "runtime"`） | Full ARM64 | `~3.34 MiB`<br /><sub>一次安装 · 全员共用</sub> | 唯一官方公共底座：内置全部 9 款官方插件核心 + 全部 8 个开放社区通用能力（`lua` / `httpd` / `proxy` / `qr` / `fetch` / `json` / `kv` / `notify`，含 Go 层安全反代/WebSocket、管理端 SSE、流式上传下载、网络探活、二维码与 USB/tmpfs 沙箱），官方与社区轻量插件共用同一份只读代码页（BE5100 真机已验证） |
| [zteplus-plugin-lan-speed](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | `zteplus-cat-monitor`（监控与诊断） | 内网测速与链路监控（纯 Go 零依赖） | Full ARM64 | **`~15 KiB`** | 免命令行浏览器一键测内网 Wi-Fi 上下行/延迟/抖动、位置对比与 2h 链路质量趋势（`non_cpu0` 绑核、纯内存零闪存磨损） |
| [zteplus-plugin-ddns](https://github.com/MiohalationM/zteplus-plugin-ddns) | `zteplus-cat-network`（网络与互联） | 多平台动态域名同步（纯 Go 零依赖） | Full ARM64 | **`~15 KiB`** | 支持 Cloudflare / 阿里云 / 腾讯云 DNSPod / Webhook，支持路由器网卡直读、IPv6 动态前缀拼接、宿主通知与断线重连即刻同步 |
| [zteplus-plugin-wireguard](https://github.com/MiohalationM/zteplus-plugin-wireguard) | `zteplus-cat-network`（网络与互联） | WireGuard 回家组网（开源用户态核心） | Full ARM64 | **`~30 KiB`** | 内置开源用户态 WireGuard 与二维码导出，手机扫码连回家访问路由器与内网设备，接口级转发不破坏原厂 FFE 加速 |
| [zteplus-plugin-tailscale](https://github.com/MiohalationM/zteplus-plugin-tailscale) | `zteplus-cat-network`（网络与互联） | Tailscale 异地组网（纯 Go LocalAPI） | Full ARM64 | **`~3.65 MiB`**<br /><sub>含精简核心</sub> | 免公网 IP 零配置异地组网、子网路由与出口节点，内置纯 Go 扫码绑定与宿主掉线/过期通知；轻量版省略重复控制面、仅携精简 `tailscaled` |
| [zteplus-plugin-home-dns](https://github.com/MiohalationM/zteplus-plugin-home-dns) | `zteplus-cat-dns`（DNS 与过滤） | 家庭内网域名与 DNS 守护（纯 Go 零依赖） | Full ARM64 | **`~15 KiB`** | 给路由器/NAS 配好记的内网域名（支持通配符）、按后缀分流内网 DNS 与一键家庭守护过滤；完整示范 `network.dns_port`、`RPKG_UPSTREAM_DNS` 宿主加密上游复用与异常毫秒回落 |
| [zteplus-plugin-net-capture](https://github.com/MiohalationM/zteplus-plugin-net-capture) | `zteplus-cat-monitor`（监控与诊断） | 全屋抓包与流量分析（纯 Go 零依赖） | Full ARM64 | **`~9 KiB`** | 基于 `AF_PACKET` 与内核 BPF 的全屋局域网抓包：按设备透视协议、DNS/HTTP/TLS/QUIC v1 域名与异常，短时纯内存环形抓包并一键导出 Wireshark `.pcap`，不改原厂 FFE 加速、零闪存磨损 |
| [zteplus-plugin-smart-qos](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | `zteplus-cat-network`（网络与互联） | 智能流控与单设备限速（纯 Go 零依赖） | Full ARM64 | **`~12 KiB`** | 基于原厂 `tc` HTB + 纯 Go Netlink `fq_codel` 抗缓冲膨胀，默认仅上行 SQM 与游戏/ACK 优先，双向模式内网互传 `2500mbit` 旁路零限速，保留原厂 FFE 加速、停机自动清理 |
| [zteplus-plugin-ssh-tunnel](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | `zteplus-cat-network`（网络与互联） | SSH 反向穿透网关（`v1.1.2`，纯 Go） | Full ARM64 | **`~20 KiB`** | 免服务端安装 SSH 反向穿透网关（配合 VPS / Cloudflare Tunnel / Caddy / Nginx / 1Panel 或本地跳板），升级三步引导向导、单端口泛域名入口（通过 RPKG v1.2 `plugins:read` 自动发现已装插件）、断电重启远端端口自动补绑与连通性即时诊断，内置可选 TOTP 2FA 与限时自动关门（`min_host_version: 2.2.0`；BE5100 真机已验证） |
| [zteplus-plugin-mcast-relay](https://github.com/MiohalationM/zteplus-plugin-mcast-relay) | `zteplus-cat-network`（网络与互联） | IPTV 组播转单播（`v1.0.0`，纯 Go 零依赖） | Full ARM64 | **`~10 KiB`** | 将已有 UDP / RTP 组播频道转为局域网 HTTP 直播或定向 UDP 单播，支持 M3U/TXT 批量导入、在线试收、多人共享按需退组与联网设备页快捷推送（`web_ui.device_action`），不修改原厂驱动/VLAN/FFE |

> <sub>说明：表格展示搭配官方公共组件后的轻量版增量体积（`tailscale` 含精简核心）；独立版完整包仍保留在各插件 GitHub Releases 作为可选备用。小闪存机型亦可通过 [`tools/multicall_box/build_box.py`](../tools/multicall_box/build_box.py) 将纯标准库插件以极小增量编入 `zteplus-compact`，实测详情见 [`MULTICALL-PLUGIN-BOX-POC.md`](../docs/design/MULTICALL-PLUGIN-BOX-POC.md)。</sub>
>
> 官方插件发布者 Ed25519 公钥：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`（随各插件 Release 的 `zteplus-official-plugins.pub` 提供）。

---

## 二、开发模板与契约示范（供开发者参考）

以下目录为脚手架模板、契约回归样本或第三方二进制封装配方（其中 `ui-starter`、`ddns-go`、`iperf3` **不是直接可用的成品包**，需按各自 README 配合业务代码或外部二进制打包）：

| 目录 | 类型 | 适用平台 | 说明 |
|---|---|---|---|
| [lua-starter/](lua-starter/) | 社区轻量 Lua 插件模板（`~4 KiB`） | 任意（`arch: "any"`） | 免 Go 编译，复用 `zteplus-box v2.6.0+` 的 Lua 5.1 沙箱（含 Web 面板、KV、定时器、`host_api` 及反代/WebSocket/管理端 SSE/流式传输/探活/二维码配方） |
| [ui-starter/](ui-starter/) | 前端 SDK 起手模板 | Full ARM64 | 2 行接入 `/api/v1/rpkg-sdk/theme.css` 与 `bridge.js`，零框架对齐原生亮暗色与无缝画布 |
| [home-note/](home-note/) | 纯静态页面示例（`kind: "page"`） | 任意（`arch: "any"`） | 零后台进程、零内存占用，直接打包即可挂载到侧栏菜单 |
| [ddns-go/](ddns-go/) | 第三方静态二进制封装配方 | Full ARM64 | 演示 `ui-schema.json` + 模板渲染 + 系统 CA + Web 后台反代（需自备 `ddns-go` 二进制） |
| [iperf3/](iperf3/) | 按需诊断服务封装配方 | Full ARM64 | 演示 `restart: "never"` 与 `network.lan_ports` 局域网端口声明（需自备静态 `iperf3` 二进制） |

---

## 三、上架社区插件市场（单插件单仓库与自动分发）

ZTEPlus 控制台「插件 → 社区插件市场」直接通过 GitHub Topics（`topic:zteplus-plugin`）检索公开仓库，并读取该仓库的 **Latest Release** 附件：

1. **单插件单仓库（免审核）**：每个需要被社区市场独立搜索、排序与自动更新的插件，应发布至**独立的公开、未归档 GitHub 仓库**（例如 `your-name/zteplus-plugin-foo`），写好仓库 `Description`、添加发现 Topic **`zteplus-plugin`** 与推荐 7 选 1 的标准分类 Topic **`zteplus-cat-*`**（按需叠加可选硬件能力 Topic），并发布**正式 Release**（非 Draft、非 Pre-release）上传 `.rpkg`（以及可选的单个 `.pub` 公钥，≤ `256 B` 时面板自动选中验签；不签名或仅本地使用的包也可直接本地导入）。
   - **7 个长期固定分类 Topics（`zteplus-cat-*`，推荐每仓选 1 个）**：
     - `zteplus-cat-network` — **网络与互联**（WireGuard、Tailscale、DDNS、智能流控、内网穿透、组网与流量转发等）
     - `zteplus-cat-dns` — **DNS 与过滤**（内网域名解析、加密 DNS、广告/追踪过滤、自定义解析等）
     - `zteplus-cat-security` — **安全与管控**（家长控制/上网时段管控、设备隔离、防火墙审计、ACME 证书管理等）
     - `zteplus-cat-monitor` — **监控与诊断**（全屋抓包、内网测速、流量/延迟监控、诊断与指标采集等）
     - `zteplus-cat-smarthome` — **智能家居与通知**（米家、Home Assistant、MQTT、在离家联动、消息推送、WOL 等）
     - `zteplus-cat-storage` — **存储与下载**（USB 挂载、SMB/WebDAV/文件索引、轻下载、文件同步与备份等；面向带 USB 接口机型预留）
     - `zteplus-cat-tools` — **实用工具**（纯前端页面插件、快捷脚本、终端工具、通用小组件等；未命中前 6 类时默认归入）
   - **2 个可选硬件能力 Topics**：
     - `zteplus-lite` — 明确提供 `armv5` 或 `any` 构建并兼容 `ZTEPlus-Lite` 单槽机型（如 E2631 Lite），市场卡片自动展示「兼容 Lite」微标。
     - `zteplus-usb` — 依赖外接 USB 存储扩展（如 BE7200 Pro+ 等带 USB 接口机型），市场卡片与安装详情自动展示「需 USB 存储」提示，避免无 USB 机型误装。
   - **空分类自动隐藏与仓库链接直达**：控制台市场对暂无匹配插件的分类自动隐藏，社区发布新分类插件后分类 Tab 自动出现（无需升级固件）；除关键词检索外，亦支持直接粘贴 GitHub 仓库链接（如 `https://github.com/<owner>/<repo>`）或 `owner/repo` 自动定位仓库并打开其 **Latest Release** 按本机架构/空间推荐安装（下载链路内置弱网空闲停滞检测与自动断点续传；如需安装历史版本或本地包，可下载后通过「本地导入 `.rpkg`」安装）。
2. **多变体按机型自动分发与升级**：同一插件若面向不同架构或闪存容量提供多个构建，直接上传至同一个 Release 并保持相同 `manifest.id`（后续发版升级时严格递增 `manifest.revision` 即可触发自动更新提示）：
   - `<id>-arm64.rpkg`：ARM64 独立版（空间充裕或未装公共组件时的备用）；
   - `<id>-arm64-slim.rpkg`：ARM64 精简版（紧凑闪存机型如 BE5100 空间不足时自动匹配）；
   - `<id>-arm64-shared.rpkg`：ARM64 轻量版（配合官方公共组件 `zteplus-box` 或内建 `builtin_applets` 的 `zteplus-compact` 使用，官方纯 Go 插件约 `9–30 KiB`）；
   - `<id>-armv5.rpkg`：Lite ARMv5 单槽版本；
   - `<id>-any.rpkg`：纯脚本 / 静态页（`arch: "any"`）。

> **USB 外部存储（`v2.1` Beta）**：完整版宿主现已支持只读发现 `/proc/mounts`、按 `.zteplus/volume-id` 隔离绑定外置 USB 存储（绝不调用 `umount`，对原厂 Samba/FTP 零干扰）。USB 插件包体上限 `128 MiB`、展开上限 `256 MiB`、保留 `≥ 64 MiB` 可用底线，`FAT32`/`exFAT`/`NTFS` 自动经 `tmpfs` `.exec-cache` 透明暂存执行；内置闪存仍严格维持 `/Plugin ≥ 2.5 MiB`、Lite `/status ≥ 2.50 MiB`。详见 [`docs/design/RPKG-V1.md`](../docs/design/RPKG-V1.md)。

---

## 四、零路由器开发、打包与离线校验

```bash
# 0. v2.1+ 零路由器脚手架与本地模拟宿主（script | go | page | runtime）
cd src/zteplus
go run ./cmd/rpkg init -template go -id my-plugin -name "我的插件" -out /tmp/my-plugin
go run ./cmd/rpkg dev  -dir /tmp/my-plugin -listen 127.0.0.1:9098 -theme light
# 模拟宿主自动注入 SDK 主题/桥接/上下文、CSP (script-src 'self')、64 KiB 日志环与 $RPKG_HOST_API

# 1. Go / Python RPKG v1 双端离线互操作校验
cd ../..
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -p 'test_rpkg_interop.py' -v

# 2. 最简 10 秒纯 Shell 脚本插件打包（无需 Go 或 cmd/rpkg）
tar czf my-script.rpkg manifest.json bin/run.sh

# 3. 使用 cmd/rpkg 打包并签名第三方静态二进制
cd src/zteplus
go run ./cmd/rpkg keygen -key /tmp/publisher.key -pub /tmp/publisher.pub
go run ./cmd/rpkg pack \
  -dir ../../plugins/ddns-go \
  -main /path/to/ddns-go-linux-arm64 \
  -key /tmp/publisher.key \
  -out /tmp/ddns-go.rpkg

# 4. Go CLI + 独立 Python 双端离线校验
go run ./cmd/rpkg verify -in /tmp/ddns-go.rpkg -pub /tmp/publisher.pub
python3 -I ../../tools/verify_rpkg.py --in /tmp/ddns-go.rpkg --pub /tmp/publisher.pub
```

完整契约详见 [docs/design/RPKG-V1.md](../docs/design/RPKG-V1.md)、官方公共组件基准 [docs/design/MULTICALL-PLUGIN-BOX-POC.md](../docs/design/MULTICALL-PLUGIN-BOX-POC.md) 与 AI 插件适配指南 [skills/zteplus-plugin-adapt/SKILL.md](../skills/zteplus-plugin-adapt/SKILL.md)。
