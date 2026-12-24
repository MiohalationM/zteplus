# ZTEPlus 插件生态与 `.rpkg` 打包指南

ZTEPlus 2.0 的 `.rpkg`（Router Package）坚持**“宿主提供通用能力、开发者决定功能实现、用户自主选择安装”**的实用设计：
- **标准压缩包**：支持 `.tar.gz`（默认）、`.tar`（推荐配合 `xz -9e --lzma2=dict=2MiB --check=crc32` 压缩内嵌二进制）或 `.tar.xz`，`manifest.json` 放根目录。
- **零胶水运行**：直接运行原生 Linux 静态二进制或 `#!/bin/sh` 脚本，无空 `chroot` 牢笼，可直接访问 `/etc/ssl/certs`、`/etc/resolv.conf`、持久可写 `${RPKG_DATA_DIR}`，stdout/stderr 实时进入面板 64 KiB 内存日志。
- **可选签名**：官方与社区仓库可附带 Ed25519 签名（`signature.sig` + `.pub`）；个人本地自制包不签名也可直接导入安装。
- **原生网络组合层**：同一插件可同时声明 `network.dns_port`（原生 UDP/TCP DNS 转发，ZTEPlus `v2.0.1+` 自动注入无环路 `RPKG_UPSTREAM_DNS` 复用宿主加密上游与缓存，异常毫秒回落）与 `network.redirect_tcp_port` / `redirect_udp_port`（内核 `iptables -t nat` 专属 `ZTEPLUS_PLUG_<ID>` 链 `REDIRECT`，支持可选 `network.redirect_cidrs` 按网段接管并保留非目标流量 FFE 硬件直通，重启随自启自动恢复）；高级组网场景可声明 `privileged: true` + `net_up`/`net_down` 钩子（接口级转发保护原厂 FFE 硬件加速）。
- **原生界面 SDK、宿主通知桥与按机型自动分发**：支持 `ui-schema.json` + 模板、`config_files` 原始配置编辑，以及 2 行接入 `/api/v1/rpkg-sdk/theme.css` + `bridge.js` 的原生亮暗色 Web 界面；ZTEPlus `v2.0.2+` 自动注入仅本机可达的 `RPKG_NOTIFY_URL` / `RPKG_NOTIFY_TOKEN`，插件无需重复填写推送密钥即可复用路由器统一通知渠道；社区市场与自动更新按路由器架构与 `/Plugin` 余量自动匹配完整版 / 精简版。

---

## 一、官方正式插件（7 款 · 独立公开仓库 · 已上架插件市场）

官方 7 款正式插件均维护在各自的独立公开 GitHub 仓库中（独立 CI、源码、详细文档、Ed25519 签名 Release 与 `zteplus-plugin` Topic），与主仓 `src/zteplus/go.mod` 完全解耦：

| 官方插件仓库 | 定位与形态 | 适用平台 | 典型体积 | 说明 |
|---|---|---|---|---|
| [zteplus-plugin-lan-speed](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | 内网测速与链路监控（纯 Go 零依赖） | Full ARM64 | `~2.1 MiB` | 免命令行浏览器一键测内网 Wi-Fi 上下行/延迟/抖动、位置对比与 2h 链路质量趋势（`non_cpu0` 绑核、纯内存零闪存磨损） |
| [zteplus-plugin-ddns](https://github.com/MiohalationM/zteplus-plugin-ddns) | 多平台动态域名同步（纯 Go 零依赖） | Full ARM64 | `~2.1 MiB` | 支持 Cloudflare / 阿里云 / 腾讯云 DNSPod / Webhook，原生支持路由器网卡直读、IPv6 动态前缀 + 设备后缀拼接与宿主通知推送 |
| [zteplus-plugin-wireguard](https://github.com/MiohalationM/zteplus-plugin-wireguard) | WireGuard 回家组网（开源用户态核心） | Full ARM64 | `~2.3 MiB` | 内置开源用户态 WireGuard 与二维码导出，手机扫码连回家访问路由器与内网设备，接口级转发不破坏原厂 FFE 加速 |
| [zteplus-plugin-tailscale](https://github.com/MiohalationM/zteplus-plugin-tailscale) | Tailscale 异地组网（纯 Go LocalAPI + 双变体） | Full ARM64 | 精简 `~4.3 MiB`<br />完整 `~18.5 MiB` | 免公网 IP 零配置异地组网、子网路由与出口节点，内置纯 Go 扫码绑定与宿主掉线/过期通知；Release 同发完整与精简双变体，市场按闪存自动匹配 |
| [zteplus-plugin-home-dns](https://github.com/MiohalationM/zteplus-plugin-home-dns) | 家庭内网域名与 DNS 守护（纯 Go 零依赖） | Full ARM64 | `~2.0 MiB` | 给路由器/NAS 配好记的内网域名（支持通配符）、按后缀分流内网 DNS 与一键家庭守护过滤；完整示范 `network.dns_port`、`RPKG_UPSTREAM_DNS` 宿主加密上游复用与异常毫秒回落 |
| [zteplus-plugin-net-capture](https://github.com/MiohalationM/zteplus-plugin-net-capture) | 全屋抓包与流量分析（纯 Go 零依赖） | Full ARM64 | `~2.0 MiB` | 基于 `AF_PACKET` 与内核 BPF 的全屋局域网抓包：按设备透视协议、DNS/HTTP/TLS/QUIC v1 域名与异常，短时纯内存环形抓包并一键导出 Wireshark `.pcap`，不改原厂 FFE 加速、零闪存磨损 |
| [zteplus-plugin-smart-qos](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | 智能流控与单设备限速（纯 Go 零依赖） | Full ARM64 | `~2.1 MiB` | 基于原厂 `tc` HTB + 纯 Go Netlink `fq_codel` 抗缓冲膨胀，默认仅上行 SQM 与游戏/ACK 优先，双向模式内网互传 `2500mbit` 旁路零限速，保留原厂 FFE 加速、停机自动清理 |

> 官方插件发布者 Ed25519 公钥：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`（随各插件 Release 的 `zteplus-official-plugins.pub` 提供）。

---

## 二、开发模板与契约示范（供开发者参考）

以下目录为脚手架模板、契约回归样本或第三方二进制封装配方（其中 `ui-starter`、`ddns-go`、`iperf3` **不是直接可用的成品包**，需按各自 README 配合业务代码或外部二进制打包）：

| 目录 | 类型 | 适用平台 | 说明 |
|---|---|---|---|
| [ui-starter/](ui-starter/) | 前端 SDK 起手模板 | Full ARM64 | 2 行接入 `/api/v1/rpkg-sdk/theme.css` 与 `bridge.js`，零框架对齐原生亮暗色与无缝画布 |
| [home-note/](home-note/) | 纯静态页面示例（`kind: "page"`） | 任意（`arch: "any"`） | 零后台进程、零内存占用，直接打包即可挂载到侧栏菜单 |
| [ddns-go/](ddns-go/) | 第三方静态二进制封装配方 | Full ARM64 | 演示 `ui-schema.json` + 模板渲染 + 系统 CA + Web 后台反代（需自备 `ddns-go` 二进制） |
| [iperf3/](iperf3/) | 按需诊断服务封装配方 | Full ARM64 | 演示 `restart: "never"` 与 `network.lan_ports` 局域网端口声明（需自备静态 `iperf3` 二进制） |

---

## 三、上架社区插件市场（单插件单仓库与自动分发）

ZTEPlus 控制台「插件 → 社区插件市场」直接通过 GitHub Topics（`topic:zteplus-plugin`）检索公开仓库，并读取该仓库的 **Latest Release** 附件：

1. **单插件单仓库（免审核）**：每个需要被社区市场独立搜索、排序与自动更新的插件，应发布至**独立的公开、未归档 GitHub 仓库**（例如 `your-name/zteplus-plugin-foo`），写好仓库 `Description`、添加 **`zteplus-plugin`** Topic，并发布**正式 Release**（非 Draft、非 Pre-release）上传 `.rpkg`（以及可选的单个 `.pub` 公钥，≤ `256 B` 时面板自动选中验签；不签名或仅本地使用的包也可直接本地导入）。
2. **多变体按机型自动分发与升级**：同一插件若面向不同架构或闪存容量提供多个构建，直接上传至同一个 Release 并保持相同 `manifest.id`（后续发版升级时严格递增 `manifest.revision` 即可触发自动更新提示）：
   - `<id>-arm64.rpkg`：ARM64 完整版（空间充裕机型如 BE7200 Pro+ 自动优先匹配）；
   - `<id>-arm64-slim.rpkg`：ARM64 精简版（紧凑闪存机型如 BE5100 空间不足时自动匹配）；
   - `<id>-armv5.rpkg`：Lite ARMv5 单槽版本；
   - `<id>-any.rpkg`：纯脚本 / 静态页（`arch: "any"`）。

---

## 四、快速打包与离线校验

```bash
# 1. Go / Python RPKG v1 双端离线互操作校验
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

完整契约详见 [docs/design/RPKG-V1.md](../docs/design/RPKG-V1.md) 与 AI 插件适配指南 [skills/zteplus-plugin-adapt/SKILL.md](../skills/zteplus-plugin-adapt/SKILL.md)。
