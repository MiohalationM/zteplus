# 第三方软件声明与许可证合规（THIRD PARTY NOTICES）

> 本文件是 `ZTEPlus` 发布物的合规基线，随每个发行版更新。
> 项目主体以 **GPL-3.0** 发布；随包分发或依赖的第三方组件、版本、许可证与可复现构建方法如下。
>
> **合规提醒**：本文是工程合规清单，**不是法律意见**。GPL/MPL 的最终解释、聚合边界与安装信息义务
> 应由法务确认。

---

## 1. 一次性结论（发布前必读）

| 组件 | 版本 / 锁定点 | 许可证 | 分发形态 | 结论 |
|---|---|---|---|---|
| `meow-rs`（默认代理核心） | `0.31.1` · commit `8795f507d2785c03573b8b45e3d9910d2634c0c1` | **MIT** | 独立静态二进制（`meow-rs.xz`，由 CI 从锁定提交自动构建并随 GitHub Releases 附带） | ✅ 保留 MIT 声明即可 |
| `mihomo`（备选核心） | `v1.19.34` · commit `0455d0d28c4526937380505153e65a843d8612e8` | **GPL-3.0** | 独立静态二进制（`mihomo-lite.xz`） | ✅ 随项目 GPL-3.0 发布，提供对应源码 |
| `zashboard`（面板） | `v3.30.0` · `dist-no-fonts.zip` | **MIT** | 预 gzip 静态资源（`/Plugin/zteplus/panel/`） | ✅ 保留 MIT 声明即可 |
| 4B8 ROM `BusyBox` | `v1.35.0`（`/lxc/lxclower/bin/busybox`） | **GPL-2.0** | **不随包分发**，运行时调用设备自带 | ✅ 无需分发源码（非本项目分发物） |
| `dropbear`（SSH） | `2026.94`（raw ELF SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`） | MIT-style | **经 `companion/core/workflow/assets/dropbear.gz` 以 `go:embed` 内嵌进 `ZTEPlus-Tool` 用于离线 SSH 引导**（部署至独立 `/Plugin/ssh32/`）；**不打包入路由器 `zteplus.xz`** | ✅ 保留 MIT-style 声明即可（见 §2.5、§2.7） |
| `wireguard-go` / `boringtun` | 见 §2.6 | MIT / BSD-3-Clause | Tier-2 插件（按需安装） | ✅ 保留声明 |
| `socat` / `realm` | 见 §2.6 | GPL-2.0 / MIT | Tier-2 插件 | ⚠️ `socat` 为 GPL-2.0，随 GPL-3.0 工程发布需保留源码指针 |
| `iperf3` | `3.17.1` | BSD-3-Clause | Tier-2 插件 | ✅ 保留声明 |
| `lego`（ACME） | 随 `http-gateway` | MIT | Tier-2 插件 | ✅ 保留声明 |
| `golang.org/x/crypto` / `x/sys` | `v0.31.0` / `v0.28.0` | **BSD-3-Clause** | 仅用于四端工具箱 `companion/`（Windows / macOS / Linux / Android，不含 iOS；路由器本体 `src/zteplus` 零第三方依赖） | ✅ 保留 BSD 声明即可 |
| `china-ip.mrs`（`meta-rules-dat`） | commit `113ba83fab9e7ac20a4ea7608764270ec7baa662`（`geo/geoip/cn.mrs`，`24,832 B`） | **GPL-3.0**（仓库许可证） | **已随仓库存放在 `companion/core/workflow/assets/china-ip.mrs` 并经 `go:embed` 打入 `ZTEPlus-Tool`**；`zteplus.xz` 本身不静态打包 | ✅ 与项目 GPL-3.0 兼容；提供源码坐标并核对上游数据许可（见 §2.7） |
| `ca-certificates.crt`（Mozilla CA 根证书包） | 源自 curl `cacert.pem` / Mozilla NSS（`167,431 B`） | **MPL-2.0** | **已随仓库存放在 `companion/core/workflow/assets/ca-certificates.crt` 并经 `go:embed` 打入 `ZTEPlus-Tool`**，安装时部署至 `/Plugin/zteplus/config/ca-certificates.crt` | ✅ 依 MPL-2.0 §3.3 与 GPL-3.0 兼容，保留 MPL-2.0 声明与来源链接（见 §2.7） |
| `meta-rules-dat` 其余 `.mrs`（`geosite/cn`、`geosite/gfw` 及 8 项场景预设） | `@meta` 分支（jsDelivr / Fastly / GitHub 镜像） | **GPL-3.0**（仓库许可证） | 仅在路由器运行期按需拉取，**不静态打包入源码或发行物** | ⚠️ 保持动态获取并核对上游数据许可（见 §2.8） |

---

## 2. 逐项声明

### 2.1 `meow-rs` 0.31.1 — MIT

```
Meow (meow-rs) — a lightweight Rust proxy core
Copyright (c) the meow-rs contributors
Upstream: https://github.com/meow-rs/meow-rs
Pinned:   commit 8795f507d2785c03573b8b45e3d9910d2634c0c1 (tag Prerelease-Alpha)
License:  MIT
```

* 本项目采用 **自编译、无 SQLite** 变体（真机实测配方）：`aarch64-unknown-linux-musl`、
  `--release`、`strip`，产物 `12.46 MiB raw / 4.85 MiB xz`。
* GitHub Releases 流水线（`.github/workflows/release.yml` 的 `build-core` 任务）在每次发版时自动从锁定提交 `8795f507d2785c03573b8b45e3d9910d2634c0c1` 按 §4.1 配方交叉编译并附带 `meow-rs.xz`、`meow-rs.xz.sha256` 及上游原始 `meow-rs-LICENSE`（打入 `ZTEPlus-LICENSES-<tag>.tar.gz`），同时写入 `manifest.json` 的 `files` 列表供工具箱开箱在线安装。
* 默认核心 `CoreDriver` 实现，见 `src/zteplus/internal/core/`。
* 分发时随附本声明、上游 `meow-rs-LICENSE` 与 MIT 许可证链接（见 §3、§5.1）。

### 2.2 `mihomo` v1.19.34 — GPL-3.0

```
mihomo (Clash Meta)
Copyright (c) the mihomo contributors
Upstream: https://github.com/MetaCubeX/mihomo
Pinned:   tag v1.19.34 (commit 0455d0d28c4526937380505153e65a843d8612e8)
License:  GNU General Public License v3.0
```

* **重要**：GitHub API 对 `main` 分支报告的 “MIT” 属于**无关仓库**（该默认分支当前是一个
  Honkai: Star Rail 数据模型项目）。`v1.19.34` tag 的 `LICENSE` 与 `README` 均为 **GPL-3.0**。
  **不要**用 GitHub API 的许可证字段做合规判断；必须锁 tag 并校验 SHA-256。
* 本项目采用**裁剪 lowmem 构建**（`deploy/poc-mihomo/`，本机产物不入库）：
  关闭 gVisor、SQLite `logbook`，产物 `33.25 MiB raw / 8.17 MiB xz`。
* 作为 `CoreDriver` 第二实现，仅在用户显式切换时使用。
* 由于 `ZTEPlus` 整体以 GPL-3.0 发布，`mihomo` 的 copyleft 义务由本项目源码公开满足；
  对应源码即上游 tag `v1.19.34` + 本文 §4.2 的构建参数。

### 2.3 `zashboard` v3.30.0 — MIT

```
zashboard
Copyright (c) the zashboard contributors
Upstream: https://github.com/Zephyruso/zashboard
Pinned:   tag v3.30.0, asset dist-no-fonts.zip
License:  MIT
```

* 以**预 gzip 静态资源**形式部署到 `/Plugin/zteplus/panel/`，由 `ZTEPlus` 的
  `/panel/` 处理器直出（`internal/server/static.go`）。
* 使用 `dist-no-fonts.zip`（2.76 MiB）而非含字体版（9.14 MiB），为 `/Plugin` 省 6.4 MiB。
* 仅支持 mihomo / meow-rs 的 Clash API；v3.23.0 起已移除 sing-box 支持。

### 2.4 4B8 ROM `BusyBox 1.35.0` — GPL-2.0（不分发）

* 路径 `/lxc/lxclower/bin/busybox`，390+ applet，1.05 MiB，**设备自带**。
* `ZTEPlus` 只在运行时调用其 `xzcat`、`sha256sum`、`mount`、`taskset` 等 applet，
  **不复制、不打包、不修改**该二进制，因此不产生分发义务。
* 如需为设备侧脚本单独分发 BusyBox，必须同时提供对应 GPL-2.0 源码。

### 2.5 `dropbear` 2026.94 — MIT-style

```
Dropbear SSH
Copyright (c) Matt Johnston
Upstream: https://github.com/mkj/dropbear
License:  MIT-style (see LICENSE in the upstream tree)
```

* **工具箱内嵌资产**：`companion/core/workflow/assets/dropbear.gz`（gzip 体积 `104,648 B`，SHA-256 `045cc283f04dd2d6f47bacfaf674d705c3b576c0742eed8c321e2811daf2bf5f`；解压后原始 ELF `191,020 B`，SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`）通过 `go:embed` 内嵌进 `ZTEPlus-Tool`，实现无外网、免手工准备 `deploy/ssh32` 的开箱离线 SSH 引导；**绝不打包入路由器本体 `zteplus.xz`**。
* 部署在独立 `/Plugin/ssh32/`，由 `ZTEPlus-Tool` 或 `tools/zteplus_setup.py bootstrap-ssh` 使用**每用户新建**
  的 Ed25519 密钥，绝不内置或共用私钥。

### 2.6 Tier-2 插件依赖

| 插件 | 组件 | 许可证 | 说明 |
|---|---|---|---|
| `vpn-wireguard` | `boringtun` / `wireguard-go` | BSD-3-Clause / MIT | ChaCha20-Poly1305，无 AES-CE 也高效 |
| `net-socat-relay` | `socat` / `realm` | GPL-2.0 / MIT | 若分发 `socat`，须提供其源码指针 |
| `http-gateway` | 自研 Go 反代 + `lego` | MIT | ACME 客户端 |
| `net-iperf3-diag` | `iperf3` | BSD-3-Clause | 只读测速工具 |

### 2.7 工具箱内嵌静态资产与依赖（`companion/`）

路由器本体 `src/zteplus/` 保持 100% 纯 Go 标准库零第三方依赖；以下组件与资产仅用于四端工具箱 `ZTEPlus-Tool`（Windows / macOS / Linux / Android，不含 iOS）：

1. **`companion/core/workflow/assets/china-ip.mrs`（`MetaCubeX/meta-rules-dat` — GPL-3.0）**
   * 上游：<https://github.com/MetaCubeX/meta-rules-dat>，固定提交 `113ba83fab9e7ac20a4ea7608764270ec7baa662`，路径 `geo/geoip/cn.mrs`；
   * 体积与校验：`24,832 B`，SHA-256 `fd433638fa52f50a68faa91e2899899f51c02cf31bb300a4720e976e2873147d`；
   * 分发形态：提交于本仓库并经 `go:embed` 内嵌进 `ZTEPlus-Tool`（供无外网环境初始化路由器时一次性写入 `/Plugin/zteplus/rules/china-ip.mrs`），**不打包进路由器控制面 `zteplus.xz`**。
   * 合规说明：`ZTEPlus` 整体以 GPL-3.0 发布，与 `meta-rules-dat` 仓库许可证一致，对应源码坐标已记录在 [`SOURCE-OFFER.md`](SOURCE-OFFER.md) §1；需注意仓库 GPL-3.0 许可证不应自动视作规则数据本身的全部上游许可条件，另行分发或镜像数据前仍应核对上游数据来源与署名要求。

2. **`companion/core/workflow/assets/ca-certificates.crt`（Mozilla CA Root Certificate Bundle / curl — MPL-2.0）**
   * 上游：Mozilla NSS CA 根证书列表，经 [curl CA Extract](https://curl.se/docs/caextract.html) 导出为 PEM 证书包（`167,431 B`）；
   * 许可证：**Mozilla Public License 2.0（MPL-2.0）**；
   * 分发形态：提交于本仓库并经 `go:embed` 内嵌进 `ZTEPlus-Tool`，安装时写入路由器 `/Plugin/zteplus/config/ca-certificates.crt`（因 BE5100 原厂 ROM 缺少 `/etc/ssl` 系统证书库）；
   * 合规说明：依据 MPL-2.0 §3.3，MPL-2.0 覆盖文件可与 GPL-3.0 作品组合分发为 Larger Work，同时保留本声明、MPL-2.0 许可证链接与上述上游获取坐标。

3. **`companion/core/workflow/assets/dropbear.gz`（Dropbear SSH `2026.94` — MIT-style）**
   * 上游：<https://github.com/mkj/dropbear>；
   * 许可证：**MIT-style**（见上游仓库 `LICENSE`）；
   * 体积与校验：gzip 压缩资产 `104,648 B`（SHA-256 `045cc283f04dd2d6f47bacfaf674d705c3b576c0742eed8c321e2811daf2bf5f`）；解压后原始 ELF `191,020 B`（SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`）；
   * 分发形态：提交于本仓库并经 `go:embed` 内嵌进 `ZTEPlus-Tool` 用于离线一键 SSH 引导（运行时解压部署至路由器 `/Plugin/ssh32/dropbear` 并配合每用户现场生成的 Ed25519 密钥），**不打包进路由器控制面 `zteplus.xz`**；
   * 合规说明：MIT-style 许可证与 GPL-3.0 兼容，随发布物保留本声明与上游链接即可。

4. **`golang.org/x/crypto`（`v0.31.0`）与 `golang.org/x/sys`（`v0.28.0`）— BSD-3-Clause**
   * 上游：<https://cs.opensource.google/go/x/crypto> · <https://cs.opensource.google/go/x/sys>；
   * 仅由 `companion/go.mod` 引入，用于纯 Go SSH 客户端与平台系统调用；Android APK 构建脚本 `companion/scripts/build-android.sh` 仅在构建期临时解析 `golang.org/x/mobile/bind`（BSD-3-Clause）并在退出时自动还原 `companion/go.mod` 与 `companion/go.sum`。

### 2.8 规则数据集（运行期按需下载，不静态打包入 `zteplus.xz`）

#### 2.8.1 内置 17 项去广告预设上游清单

路由器端 80 万级零指针去广告引擎（`MaxImportDomains = 800,000`，16 个规则槽，3 套一键组合方案 `minimal` / `balanced` / `strong`）仅内置以下公开订阅链接与默认更新周期，**不静态打包任何去广告列表文件**：

| 上游项目 | 内置预设 ID | 上游仓库 / 主页 | 许可证 / 许可说明 |
|---|---|---|---|
| **秋风广告规则（AWAvenue）** | `awavenue` | <https://github.com/TG-Twilight/AWAvenue-Ads-Rule> | **GPL-3.0** |
| **Anti-AD** | `anti_ad` | <https://github.com/privacy-protection-tools/anti-AD> | **MIT** |
| **AdGuard DNS Filter** | `adguard_dns` | <https://github.com/AdguardTeam/AdguardSDNSFilter> | **GPL-3.0** |
| **OISD** | `oisd_small`、`oisd_big` | <https://oisd.nl/>（镜像 <https://github.com/sjhgvr/oisd>） | **GPL-3.0** |
| **HaGeZi DNS Blocklists** | `hagezi_normal`、`hagezi_pro`、`hagezi_tif_mini`、`hagezi_xiaomi`、`hagezi_huawei`、`hagezi_winoffice`、`hagezi_apple` | <https://github.com/hagezi/dns-blocklists> | **GPL-3.0** |
| **AdRules DNS（Cats-Team）** | `adrules_dns` | <https://github.com/Cats-Team/AdRules> | 脚本仓库 **0BSD**；聚合规则供个人学习与自用，另行分发须核对上游过滤源许可 |
| **AdBlock DNS Lite（国内精简）** | `adblockdnslite` | <https://github.com/217heidai/adblockfilters> | **MIT** |
| **EasyList China / EasyPrivacy** | `easylistchina`、`easyprivacy` | [EasyList China](https://easylist-downloads.adblockplus.org/easylistchina.txt) · [EasyPrivacy](https://easylist.to/easylist/easyprivacy.txt) · [许可说明](https://easylist.to/pages/licence.html) | **GPLv3+ / CC BY-SA 3.0+**（The EasyList authors） |
| **Peter Lowe's Ad and Tracking Server List** | `peterlowe` | <https://pgl.yoyo.org/adservers/> | **McRae GPL v4.r53**（作者自定义非商业许可，禁止商业盈利分发；本项目仅保留链接，不静态打包） |

* 用户主动启用或刷新时由路由器向上游下载，并在设备本地以 v2 分槽压缩格式保存（`<configDir>/adblock/slot-<i>.gz` 与索引 `adblock-feed.json`）。发布镜像、示例配置或公开备份时应排除用户的 `adblock/slot-*.gz` 与 `*-feed.json`。如另行分发列表、转换产物或修改版，需按对应上游许可履行署名、许可传递及其他适用义务。

#### 2.8.2 `MetaCubeX/meta-rules-dat`（GPL-3.0）运行期 `.mrs` 规则集

路由器运行期支持通过 jsDelivr / Fastly / GitHub 三镜像按需拉取并统一自动更新以下 `.mrs` 规则集（不打包入 `zteplus.xz`）：

* **核心 3 组 `.mrs`**：
  * `china-ip`：`geo/geoip/cn.mrs`（初始离线副本仅内嵌于 `ZTEPlus-Tool`，见 §2.7；Python 脚本 `tools/zteplus_setup.py` 则按固定提交动态下载并核验 SHA-256）；
  * `china-domain`：`geo/geosite/cn.mrs`（国内全量域名）；
  * `gfw`：`geo/geosite/gfw.mrs`（海外加速名单）。
* **8 项轻量场景 `.mrs` 预设**（与用户自定义 HTTPS / 本地上传规则集共享最多 **16 个**槽位，支持按规则集独立绑定出口）：
  * `ai`：`geo/geosite/category-ai-!cn.mrs`
  * `tiktok`：`geo/geosite/tiktok.mrs`
  * `netflix`：`geo/geosite/netflix.mrs`
  * `disney`：`geo/geosite/disney.mrs`
  * `youtube`：`geo/geosite/youtube.mrs`
  * `telegram`：`geo/geosite/telegram.mrs`
  * `paypal`：`geo/geosite/paypal.mrs`
  * `scholar`：`geo/geosite/category-scholar-!cn.mrs`

### 2.9 嵌入式前端依赖（`src/zteplus/web/dist/`）

`ZTEPlus` 的 Web 控制台由 Preact + Vite 构建，并以 `go:embed` 打进单一静态二进制。随包
分发的第三方许可证全文保存在：

* [`src/zteplus/web/dist/licenses.txt`](src/zteplus/web/dist/licenses.txt)
* [`src/zteplus/web/dist/geist-license.txt`](src/zteplus/web/dist/geist-license.txt)

| 组件 | 版本 | 许可证 | 产物内声明 |
|---|---|---|---|
| `preact` | 10.29.8 | MIT | `licenses.txt` |
| `preact-compat` | 4.0.0 | MIT | `licenses.txt` |
| `preact-hooks` | 0.1.0 | MIT | `licenses.txt` |
| `jsx-runtime` | 1.0.0 | MIT | `licenses.txt` |
| `lucide-preact` | 0.562.0 | ISC（图标部分含 Feather MIT） | `licenses.txt` |
| `@fontsource-variable/geist` | 5.2.5 | SIL OFL-1.1 | `geist-license.txt` |

> 构建与版本锁定见 [`SOURCE-OFFER.md`](SOURCE-OFFER.md) §2.4 / §3；升级依赖时必须同步
> `web/package.json`、`web/package-lock.json` 与上述两个许可证文件。

---

## 3. 许可证全文位置

| 许可证 | 全文 |
|---|---|
| MIT | <https://opensource.org/license/mit> |
| ISC | <https://opensource.org/license/isc-license-txt> |
| BSD-3-Clause | <https://opensource.org/license/bsd-3-clause> |
| 0BSD | <https://opensource.org/license/0bsd> |
| MPL-2.0 | <https://www.mozilla.org/en-US/MPL/2.0/> |
| SIL OFL-1.1 | <https://openfontlicense.org/>（亦随前端保存在 `src/zteplus/web/dist/geist-license.txt`） |
| GPL-2.0 | <https://www.gnu.org/licenses/old-licenses/gpl-2.0.html> |
| GPL-3.0 | <https://www.gnu.org/licenses/gpl-3.0.html> |

发布物中通过 `ZTEPlus-LICENSES-<tag>.tar.gz` 同时附带全部随包分发组件的完整许可证与声明文本：

1. 项目根 [`LICENSE`](LICENSE)（GPL-3.0 全文）、[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md) 与 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)；
2. 嵌入式前端第三方许可证 [`src/zteplus/web/dist/licenses.txt`](src/zteplus/web/dist/licenses.txt)（`web-licenses.txt`）与 [`src/zteplus/web/dist/geist-license.txt`](src/zteplus/web/dist/geist-license.txt)（`geist-license.txt`）；
3. `meow-rs-LICENSE`（发版流水线 `build-core` 直接从锁定提交 `8795f507d2785c03573b8b45e3d9910d2634c0c1` 提取的上游 MIT 许可证原文）；
4. 仓库归档的上游许可证与来源声明（[`docs/licenses/`](docs/licenses/)）：[`dropbear-LICENSE.txt`](docs/licenses/dropbear-LICENSE.txt)、[`mozilla-ca-MPL-2.0.txt`](docs/licenses/mozilla-ca-MPL-2.0.txt)、[`golang-x-BSD-3-Clause.txt`](docs/licenses/golang-x-BSD-3-Clause.txt) 与 [`china-ip-mrs-NOTICE.txt`](docs/licenses/china-ip-mrs-NOTICE.txt)。

---

## 4. 可复现构建配方

> 目标：任何人用相同输入可以重建出**逐字节相同**（或至少 SHA-256 可核对）的产物。
> 所有交叉编译都使用 `aarch64-unknown-linux-musl`（纯静态，无 `PT_INTERP`）。

### 4.1 `meow-rs` 0.31.1（MIT，默认核心）

```bash
git clone https://github.com/meow-rs/meow-rs && cd meow-rs
git checkout 8795f507d2785c03573b8b45e3d9910d2634c0c1

# 无 SQLite、无 gVisor 的裁剪特性集（与 tools/build_meow_arm64.sh 一致的实测配方）
cargo zigbuild --release --locked --target aarch64-unknown-linux-musl --bin meow \
  --no-default-features --features "ss,ss-obfs,trojan,vless,vless-vision,vless-encryption,vmess,snell,hysteria2,anytls,wireguard,ech-tls-tunnel,mux,shadow-tls,restls,jls,dns-server,dns-encrypted,dns-doh-h2,dns-quic,listener-http,listener-socks5,listener-tproxy,listener-mixed,listener-tun,listener-shadowsocks,api-tls,public-suffix"

xz -9e --lzma2=dict=4MiB --check=crc32 -c target/aarch64-unknown-linux-musl/release/meow > meow-rs.xz
sha256sum meow-rs.xz target/aarch64-unknown-linux-musl/release/meow
```

* 期望体积：`12.46 MiB raw / 4.85 MiB xz`（真机实测）。
* `xz` 参数必须与 ROM `xzcat` 兼容：`FORMAT_XZ`、`CHECK_CRC32`、`LZMA2 dict=4 MiB`。

### 4.2 `mihomo` v1.19.34（GPL-3.0，备选核心）

```bash
git clone https://github.com/MetaCubeX/mihomo && cd mihomo
git checkout 0455d0d28c4526937380505153e65a843d8612e8   # v1.19.34

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -tags "with_low_memory" \
  -ldflags "-s -w -X github.com/metacubex/mihomo/constant.Version=v1.19.34" \
  -o mihomo-lite .

xz -9 --check=crc32 --lzma2=preset=9e,dict=4MiB -c mihomo-lite > mihomo-lite.xz
```

* 期望体积：`33.25 MiB raw / 8.17 MiB xz`。
* 必须关闭 gVisor（真机实测仅 5.2 Mbps + 9.5% 重传）。

### 4.3 `zashboard` v3.30.0（MIT，面板）

```bash
# 直接取官方 Release 资产（无需构建）
curl -LO https://github.com/Zephyruso/zashboard/releases/download/v3.30.0/dist-no-fonts.zip
unzip -q dist-no-fonts.zip -d panel
find panel -type f -name '*.html' -o -name '*.js' -o -name '*.css' -o -name '*.svg' \
  | while read f; do gzip -9 -k -f "$f"; done
```

* `ZTEPlus` 的 `/panel/` 处理器优先返回 `<file>.gz`（`Content-Encoding: gzip`）。
* 部署体积：**2.76 MiB**（预 gzip 后）。

### 4.4 `ZTEPlus` 本体（GPL-3.0）

```bash
cd src/zteplus
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath \
  -ldflags "-s -w \
    -X main.buildVersion=1.0.0 \
    -X main.buildCommit=$(git rev-parse --short HEAD) \
    -X zteplus/internal/clock.BuildEpochUnix=$(date +%s)" \
  -o ../../dist/zteplus .

# 官方 Release 会在压缩前向原始 ELF 末尾追加 80 字节 Ed25519 签名尾标（ZTEPSIG1），详见 .github/workflows/release.yml
xz -9e --lzma2=dict=4MiB --check=crc32 -c ../../dist/zteplus > ../../dist/zteplus.xz
```

* v1.0.0 期望体积：`zteplus.xz ≈ 3.24 MiB`（内嵌 Web UI `≈ 185 KiB` gzip，静态 AArch64 ELF，CRC32 xz）。

### 4.5 Tier-2 插件

```bash
# WireGuard（boringtun）
cargo build --release --target aarch64-unknown-linux-musl

# WireGuard（wireguard-go）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w"

# iperf3
CC=aarch64-linux-musl-gcc ./configure --disable-shared --enable-static && make

# 打包 + 签名
python tools/cpk_pack.py pack \
  --manifest plugins/vpn-wireguard/manifest.json \
  --ui-schema plugins/vpn-wireguard/ui-schema.json \
  --binary ./wireguard-go --out dist/vpn-wireguard-1.0.2.cpk \
  --sign-key keys/cpk_ed25519
```

---

## 5. 源码分发与校验

| 发布物 | 必须公开的源码 / 来源 | 校验方式 |
|---|---|---|
| `zteplus.xz` | 本仓库 `src/zteplus/` + `web/` + 构建参数（§4.4） | `sha256sum` + 内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标 + `manifest.json` |
| `ZTEPlus-Tool`（Windows / macOS / Linux / Android，不含 iOS） | 本仓库 `companion/`（含 `golang.org/x/crypto` BSD-3-Clause、内嵌 `dropbear.gz` MIT-style、`china-ip.mrs` GPL-3.0 与 `ca-certificates.crt` MPL-2.0） | 各平台产物 `.sha256` |
| `meow-rs.xz`（独立代理核心，CI 自动随 Release 附带） | 上游 commit `8795f507d2785c03573b8b45e3d9910d2634c0c1` + §4.1 参数（`.github/workflows/release.yml` `build-core`） | `meow-rs.xz.sha256` + `manifest.json` |
| `mihomo-lite.xz`（备选核心，可选随包） | 上游 tag `v1.19.34` + §4.2 参数 | `sha256sum` |
| `panel/`（zashboard，可选随包） | 上游 `v3.30.0` 资产 | `sha256sum` |
| `.cpk` 插件（按需扩展） | 插件源码 + `manifest.json` + `ui-schema.json` | Ed25519 签名 + `cpk_pack verify` |

### 5.1 GitHub Releases 自动发布产物表（正式签发共 20 个文件，与 `.github/workflows/release.yml` 一致）

| # | Release 文件名 | 平台 / 用途 | 校验 / 签名 |
|---:|---|---|---|
| 1 | `zteplus.xz` | 路由器端静态 ARM64 控制面（`≈ 3.24 MiB`，CRC32 xz） | 正式 tag 发布强制内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标 |
| 2 | `zteplus.xz.sha256` | `zteplus.xz` SHA-256 校验值 | `sha256sum -c` |
| 3 | `meow-rs.xz` | 路由器端静态 ARM64 默认代理核心（`0.31.1` / MIT，无 SQLite，CRC32 xz，由 `build-core` 从锁定提交 `8795f507…` 自动构建） | 见 #4 |
| 4 | `meow-rs.xz.sha256` | `meow-rs.xz` SHA-256 校验值 | `sha256sum -c` |
| 5 | `manifest.json` | 路由器在线自更新与工具箱一键在线安装元数据清单（`files` 同时包含 `zteplus.xz` 与 `meow-rs.xz`） | 正式 tag 发布强制同时包含 `signature`（针对 `zteplus.xz`，兼容路由器自更新）与 `manifest_signature`（针对 `ZTEPLUS-MANIFEST-V1` 规范载荷） |
| 6 | `manifest.json.sig` | `manifest.json` 规范载荷（`ZTEPLUS-MANIFEST-V1`）独立 Ed25519 Base64 签名文件（正式 tag 发布必附） | Ed25519 验签（与 `manifest.json` 中 `manifest_signature` 一致） |
| 7 | `ZTEPlus-LICENSES-<tag>.tar.gz` | 全套许可证合规包（含 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`SOURCE-OFFER.md`、`web-licenses.txt`、`geist-license.txt`、`meow-rs-LICENSE`、`dropbear-LICENSE.txt`、`mozilla-ca-MPL-2.0.txt`、`golang-x-BSD-3-Clause.txt`、`china-ip-mrs-NOTICE.txt`） | 见 #8 |
| 8 | `ZTEPlus-LICENSES-<tag>.tar.gz.sha256` | 许可证合规包 SHA-256 校验值 | `sha256sum -c` |
| 9 | `ZTEPlus-Tool-windows-amd64.exe` | Windows x86_64 工具箱（GUI + `--cli` + `ctl`/`mcp`，内嵌 Dropbear 2026.94） | 见 #10 |
| 10 | `ZTEPlus-Tool-windows-amd64.exe.sha256` | Windows 产物 SHA-256 | `sha256sum -c` |
| 11 | `ZTEPlus-Tool-darwin-arm64.app.zip` | macOS Apple Silicon 工具箱（`ZTEPlus Tool.app` + `README-macOS.txt`） | 见 #12 |
| 12 | `ZTEPlus-Tool-darwin-arm64.app.zip.sha256` | macOS arm64 产物 SHA-256 | `sha256sum -c` |
| 13 | `ZTEPlus-Tool-darwin-amd64.app.zip` | macOS Intel 工具箱（`ZTEPlus Tool.app` + `README-macOS.txt`） | 见 #14 |
| 14 | `ZTEPlus-Tool-darwin-amd64.app.zip.sha256` | macOS amd64 产物 SHA-256 | `sha256sum -c` |
| 15 | `ZTEPlus-Tool-linux-amd64` | Linux x86_64 静态工具箱 | 见 #16 |
| 16 | `ZTEPlus-Tool-linux-amd64.sha256` | Linux amd64 产物 SHA-256 | `sha256sum -c` |
| 17 | `ZTEPlus-Tool-linux-arm64` | Linux ARM64 静态工具箱 | 见 #18 |
| 18 | `ZTEPlus-Tool-linux-arm64.sha256` | Linux arm64 产物 SHA-256 | `sha256sum -c` |
| 19 | `ZTEPlus-Tool-android-arm64.apk` | Android ARM64 (API 26+) 正式签名工具箱应用（内嵌 `zteplus.aar` 与 Dropbear 2026.94，不含 iOS；手动 `workflow_dispatch` 未配置签名密钥时改名为 `ZTEPlus-Tool-android-debug-preview.apk`） | 见 #20（正式 tag 发布强制要求 Release Keystore 签名） |
| 20 | `ZTEPlus-Tool-android-arm64.apk.sha256` | Android APK SHA-256 | `sha256sum -c` |

> 正式 tag 推送（`push` `v*`）强制先通过全套 CI 门禁，并强制要求配置 `RELEASE_ED25519_PRIVATE_KEY` 与 Android 正式签名 Secrets，杜绝静默发布未签名清单或 Debug APK；随每个 Release 均附带完整 `ZTEPlus-LICENSES-<tag>.tar.gz`。如额外分发备选核心 `mihomo-lite.xz`、独立面板 `zashboard` 或 `.cpk` 插件，须同步附带对应的 SHA-256 与许可证声明。

`.cpk` 发布包另需 `signature.sig` 与发布者公钥；设备侧
`auth.trusted_ed25519_keys` 只信任发布者公钥，`auth.require_signature=true` 时拒绝未签名包。

---

## 6. 已知许可证风险

1. **`mihomo` 的 “MIT” 是供应链陷阱**：GitHub API 默认分支与发布 tag 不一致。
   必须以 tag + `LICENSE` 文件 + SHA-256 三重锁定。
2. **`meta-rules-dat` 仓库使用 GPL-3.0**：`companion/core/workflow/assets/china-ip.mrs` 已内嵌于 `ZTEPlus-Tool`（与本项目 GPL-3.0 兼容，对应源码坐标见 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)），路由器控制面 `zteplus.xz` 本身不打包任何 `.mrs`；其余核心与场景 `.mrs` 均为运行期动态拉取。二次分发或镜像规则数据时仍须核对其上游数据许可。
3. **`ca-certificates.crt` 使用 MPL-2.0**：内嵌于 `ZTEPlus-Tool`（`companion/core/workflow/assets/ca-certificates.crt`），依据 MPL-2.0 §3.3 与 GPL-3.0 Larger Work 兼容，须保留 MPL-2.0 声明与来源说明。
4. **Peter Lowe 去广告列表（`pgl.yoyo.org`）为非商业许可（McRae GPL v4.r53）**：禁止用于商业盈利分发；本项目仅在预设清单中保留链接，绝不静态打包该列表内容。
5. **`sing-box` 的附加名称限制**：即使 GPL-3.0 也禁止用其名称暗示关联；本项目不使用。
6. **Xray-core 的 MPL-2.0 Exhibit B**：不能并入 GPL 工程；本项目不打包。
7. **`socat` 为 GPL-2.0**：若随包分发 `net-socat-relay` 的 `socat` 二进制，
   须同时提供其源码指针与 GPL-2.0 全文。

---

## 7. 更新流程

1. 任何依赖、内嵌资产或预设上游清单升级必须先同步本文件与 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)；
2. `python tools/cpk_pack.py verify` 与 `python -m unittest discover -s tools`（Python 3.10+，CI 基线 Python 3.12）必须全绿；
3. 发布前检查仓库与文档中无私钥或占位符泄漏；
4. 同步更新 `docs/ROADMAP.md` 与发行说明。
