# 第三方软件声明与许可证合规（THIRD PARTY NOTICES）

> 本文件是 `ZTEPlus` 公开纯净合规发行版（目标基线 **`v2.0.0`**）的合规基线，随每个发行版更新。
> 项目主体以 **GPL-3.0** 发布；本版本**不分发原厂固件镜像、闭源二进制或任何第三方转发核心，不挂返利链接**；仅面向自有零售路由器，通过局域网本机原厂管理员密码操作。
> 随包分发或依赖的第三方组件、版本、许可证与可复现构建方法如下。
>
> **合规提醒**：本文是工程合规清单，**不是法律意见**。GPL/MPL 的最终解释、聚合边界与安装信息义务
> 应由法务确认。

---

## 1. 一次性结论（发布前必读）

| 组件 | 版本 / 锁定点 | 许可证 | 分发形态 | 结论 |
|---|---|---|---|---|
| ROM `BusyBox` | 设备自带（如 `v1.35.0` / `v1.17.2`） | **GPL-2.0** | **不随包分发**，运行时调用设备自带 | ✅ 无需分发源码（非本项目分发物） |
| `dropbear`（SSH） | `2026.94`（`/Plugin` ARM32：`dropbear.gz` raw `191,020 B` SHA-256 `5951a6d5…`；精简 BusyBox ARM64 静态版：`dropbear-arm64.xz` `153,616 B` SHA-256 `eb18b4da…`；`Lite Beta` 软浮点静态版：`dropbear-arm5.xz` `135,392 B` SHA-256 `9e3a83e3…`） | MIT-style（`dropbear-arm64.xz` 与 `dropbear-arm5.xz` 另静态链接 **MIT `musl libc`**） | **经 `companion/core/workflow/assets/dropbear.gz`、`dropbear-arm64.xz` 与 `dropbear-arm5.xz` 以 `go:embed` 内嵌进 `ZTEPlus-Tool` 用于离线 SSH 引导**；**不打包入路由器 `zteplus.xz`、`zteplus-lite-arm5.xz` 或 `zteplus-lite-arm64.xz`** | ✅ 保留 MIT-style / MIT 声明与全文（见 §2.2、§2.4） |
| `musl libc`（静态链接至 `dropbear-arm64.xz` 与 `dropbear-arm5.xz`） | 随 Zig `0.17.1` 工具链（`aarch64-linux-musl` / `arm-linux-musleabi`） | **MIT** | 静态链接入 `companion/core/workflow/assets/dropbear-arm64.xz` 与 `dropbear-arm5.xz` | ✅ 保留 MIT 版权与许可全文（[`docs/licenses/LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)） |
| `socat` / `realm` | 见 §2.3 | GPL-2.0 / MIT | 历史通用模板（仓库不含二进制；插件平台 v2 重构中） | ⚠️ 若自行分发 `socat` 须提供其源码指针 |
| `iperf3` | `3.17.1` | BSD-3-Clause | 通用诊断插件模板（仓库不含二进制；插件平台 v2 重构中） | ✅ 保留声明 |
| `lego`（ACME） | 随 `http-gateway` 模板 | MIT | 历史通用模板（仓库不含二进制；插件平台 v2 重构中） | ✅ 保留声明 |
| `golang.org/x/crypto` / `golang.org/x/sys` | `v0.31.0` / `v0.28.0` | BSD-3-Clause | 仅 `companion/`（`ZTEPlus-Tool`）引入；路由器侧 `src/zteplus/` 零第三方依赖 | 见 §2.4 |
| 独立官方插件第三方依赖 | 见各独立插件仓库 | MIT / BSD-3-Clause | 5 款官方插件独立维护于 `MiohalationM/zteplus-plugin-*`，不随主仓源码分发 | 见 §2.7 |
| `ca-certificates.crt`（Mozilla CA 根证书包） | 源自 curl `cacert.pem` / Mozilla NSS（`167,431 B`） | **MPL-2.0** | **随仓库存放在 `companion/core/workflow/assets/ca-certificates.crt` 并经 `go:embed` 打入 `ZTEPlus-Tool`**，安装时部署至 `/Plugin/zteplus/config/ca-certificates.crt` | ✅ 依 MPL-2.0 §3.3 与 GPL-3.0 兼容，保留 MPL-2.0 声明与来源链接（见 §2.4） |

---

## 2. 逐项声明

### 2.1 ROM `BusyBox` — GPL-2.0（不分发）

* 设备自带（如 `/lxc/lxclower/bin/busybox` 或 `/bin/busybox`）。
* `ZTEPlus` 只在运行时调用其 applet，**不复制、不打包、不修改**该二进制，不产生分发义务。
* 如需为设备侧脚本单独分发 BusyBox，必须同时提供对应 GPL-2.0 源码。

### 2.2 `dropbear` 2026.94（MIT-style）与 `musl libc`（MIT）

```
Dropbear SSH
Copyright (c) Matt Johnston
Upstream: https://github.com/mkj/dropbear
License:  MIT-style (see docs/licenses/dropbear-LICENSE.txt)

musl libc
Copyright (c) 2005-2020 Rich Felker, et al.
Upstream: https://musl.libc.org/ (bundled via Zig 0.17.1 toolchain)
License:  MIT (see docs/licenses/LICENSE-musl-MIT.txt)
```

* **工具箱内嵌资产（三平台分置）**：
  * `companion/core/workflow/assets/dropbear.gz`（gzip `104,648 B`，SHA-256 `045cc283f04dd2d6f47bacfaf674d705c3b576c0742eed8c321e2811daf2bf5f`；原始 ELF `191,020 B`，SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`）：面向具备 `/Plugin` 与 `/lib/ld-linux.so.3` 的 4B8+/7B4+ 机型，部署于 `/Plugin/ssh32/`；
  * `companion/core/workflow/assets/dropbear-arm64.xz`（xz `153,616 B` / `150.0 KiB`，SHA-256 `eb18b4da9f55672bb9e20d4ed2fbaa9a8bd2de84c208d553ce30ab8ac0421716`；原始 ELF `350,424 B`，SHA-256 `a7cfc231779dc808c497500844fb98ec12757e4d41a039f8821d5c83e6de96df`）：由 [`tools/build_dropbear_arm64.sh`](tools/build_dropbear_arm64.sh) 使用 Zig `0.17.1`（`aarch64-linux-musl -mcpu=generic`）静态链接 **MIT `musl libc`** 构建，零 `PT_INTERP`、纯 LZMA2 + CRC32；
  * `companion/core/workflow/assets/dropbear-arm5.xz`（xz `135,392 B` / `132.2 KiB`，SHA-256 `9e3a83e352f828fafd0b01bfbb4f5ab6dedda38fb17ff83decffc48b25ca7559`；原始 ELF `314,064 B`，SHA-256 `174c43b13e1ad85291ba97eab1dd38861aa0ae78731997c0bf8c5588687ca41e`）：由 [`tools/build_dropbear_arm5.sh`](tools/build_dropbear_arm5.sh) 使用 Zig `0.17.1`（`arm-linux-musleabi -mcpu=generic+v6+soft_float`）静态链接 **MIT `musl libc`** 构建，零 VFP/NEON 指令、无外部动态库依赖。
* 三项资产均仅通过 `go:embed` 内嵌进 `ZTEPlus-Tool`，**不打包入路由器本体 `zteplus.xz`、`zteplus-lite-arm5.xz` 或 `zteplus-lite-arm64.xz`**；运行时均使用**每用户新建**的 Ed25519 密钥，绝不内置或共用私钥。
* `docs/licenses/LICENSE-musl-MIT.txt` 为取自锁定 Zig `0.17.1` 工具链（`libc/musl/COPYRIGHT`）的完整 `musl libc` 版权与 MIT 许可全文（含内部引用的 ARM/AArch64 memcpy/memset、math 与 regex 第三方许可声明），随每次发行打包入 `ZTEPlus-LICENSES-<tag>.tar.gz`。

### 2.3 通用扩展插件模板依赖（仓库不含二进制，v2 平台重构中）

| 模板 | 组件 | 许可证 | 说明 |
|---|---|---|---|
| `net-socat-relay` | `socat` / `realm` | GPL-2.0 / MIT | 若分发 `socat`，须提供其源码指针与 GPL-2.0 全文 |
| `http-gateway` | 自研 Go 反代 + `lego` | MIT | ACME 证书客户端 |
| `net-iperf3-diag` | `iperf3` | BSD-3-Clause | 局域网只读测速诊断工具 |

### 2.4 工具箱内嵌静态资产与依赖（`companion/`）

路由器本体 `src/zteplus/` 保持 100% 纯 Go 标准库零第三方依赖；以下列出全平台工具箱 `ZTEPlus-Tool`（Windows / macOS / Linux / Android / iOS）使用的资产与依赖。

1. **`companion/core/workflow/assets/ca-certificates.crt`（Mozilla CA Root Certificate Bundle / curl — MPL-2.0）**
   * 上游：Mozilla NSS CA 根证书列表，经 [curl CA Extract](https://curl.se/docs/caextract.html) 导出（`167,431 B`）；
   * 许可证：**MPL-2.0**（全文见 [`docs/licenses/mozilla-ca-MPL-2.0.txt`](docs/licenses/mozilla-ca-MPL-2.0.txt)）；
   * 分发形态：经 `go:embed` 内嵌进 `ZTEPlus-Tool`，用于补齐中兴原厂 ROM 缺失的 `/etc/ssl`。

2. **`companion/core/workflow/assets/dropbear.gz`、`dropbear-arm64.xz` 与 `dropbear-arm5.xz`**
   * 详见 §2.2，许可证全文见 [`docs/licenses/dropbear-LICENSE.txt`](docs/licenses/dropbear-LICENSE.txt) 与 [`docs/licenses/LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)。

3. **`golang.org/x/crypto`（`v0.31.0`）与 `golang.org/x/sys`（`v0.28.0`）— BSD-3-Clause**
   * 上游：<https://cs.opensource.google/go/x/crypto> · <https://cs.opensource.google/go/x/sys>；
   * 上述版本由 [`companion/go.mod`](companion/go.mod) 锁定，WireGuard 插件独立锁定的版本见 §2.7；全文见 [`docs/licenses/golang-x-BSD-3-Clause.txt`](docs/licenses/golang-x-BSD-3-Clause.txt)。Android 构建脚本 `companion/scripts/build-android.sh` 仅在构建期临时解析 `golang.org/x/mobile/bind`（BSD-3-Clause）并在退出时还原 `companion/go.mod` 与 `companion/go.sum`。

### 2.5 去广告规则数据集（运行期按需下载，不静态打包）

路由器端通用域名过滤引擎仅内置公开规则列表链接与默认更新周期，**不静态打包任何过滤列表文件**：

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

### 2.6 嵌入式前端依赖（`src/zteplus/web/dist/`）

`ZTEPlus` 的 Web 控制台由 Preact + Vite 构建，并以 `go:embed` 打进单一静态二进制。随包分发的第三方许可证全文保存在：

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

### 2.7 独立官方插件仓库

官方 5 款正式插件（`lan-speed` / `ddns` / `wireguard` / `tailscale` / `home-dns`）均维护在各自独立公开仓库中，不打入主仓 `src/zteplus/` 控制面，详细依赖与许可声明随各仓库及其 `.rpkg` 包中的 `THIRD_PARTY_LICENSES.txt` 分发：

- [**MiohalationM/zteplus-plugin-wireguard**](https://github.com/MiohalationM/zteplus-plugin-wireguard)：独立引入 `golang.zx2c4.com/wireguard`（MIT）、`rsc.io/qr`（BSD-3-Clause）、`golang.org/x/{crypto,net,sys}`（BSD-3-Clause）。
- [**MiohalationM/zteplus-plugin-tailscale**](https://github.com/MiohalationM/zteplus-plugin-tailscale)：控制器纯 Go 标准库；Release 打包时引入上游官方 `tailscaled`（BSD-3-Clause）并随包附带许可声明。
- [**lan-speed**](https://github.com/MiohalationM/zteplus-plugin-lan-speed) / [**ddns**](https://github.com/MiohalationM/zteplus-plugin-ddns) / [**home-dns**](https://github.com/MiohalationM/zteplus-plugin-home-dns)：纯 Go 标准库零第三方依赖。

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
3. 仓库归档的上游许可证与来源声明（[`docs/licenses/`](docs/licenses/)）：[`dropbear-LICENSE.txt`](docs/licenses/dropbear-LICENSE.txt)、[`LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)、[`mozilla-ca-MPL-2.0.txt`](docs/licenses/mozilla-ca-MPL-2.0.txt) 与 [`golang-x-BSD-3-Clause.txt`](docs/licenses/golang-x-BSD-3-Clause.txt)。

---

## 4. 可复现构建配方

详见 [`SOURCE-OFFER.md`](SOURCE-OFFER.md) §2：

- `zteplus.xz`、`zteplus-lite-arm5.xz` 与 `zteplus-lite-arm64.xz`：`src/zteplus/` 纯 Go 标准库交叉编译 + `xz --check=crc32`；
- `dropbear-arm64.xz` / `dropbear-arm5.xz`：[`tools/build_dropbear_arm64.sh`](tools/build_dropbear_arm64.sh) 与 [`tools/build_dropbear_arm5.sh`](tools/build_dropbear_arm5.sh)（Zig `0.17.1` + 静态 `musl libc`）；
- `ZTEPlus-Tool`：`companion/` 与 `companion/scripts/package-macos-app.sh`、`companion/scripts/build-android.sh`、`companion/scripts/build-ios.sh`。

---

## 5. 源码分发与校验

### 5.1 GitHub Releases 自动发布产物表（正式签发共 14 个文件，与 `.github/workflows/release.yml` 一致）

| # | Release 文件名 | 平台 / 用途 | 校验 / 签名 |
|---:|---|---|---|
| 1 | `zteplus.xz` | 路由器端静态 ARM64 控制面（CRC32 xz） | 正式 tag 发布强制内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标，哈希见 `SHA256SUMS.txt` |
| 2 | `zteplus-lite-arm5.xz` | 无 `/Plugin` 软浮点机型（如 `ZXHN E2631`）`ZTEPlus-Lite (Beta)` 静态 ARMv5 轻量守护（CRC32 xz `dict=2MiB`，≤ `1.65 MiB`） | 正式 tag 发布强制内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标，哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 3 | `zteplus-lite-arm64.xz` | 无 `/Plugin` ARM64 机型（如 `ZXSLC SR6110`）`ZTEPlus-Lite (Beta)` 静态 ARM64 轻量守护（CRC32 xz `dict=2MiB`，≤ `1.65 MiB`） | 正式 tag 发布强制内嵌 80 字节 `ZTEPSIG1` Ed25519 签名尾标，哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 4 | `manifest.json` | 路由器在线自更新与工具箱在线安装/原地升级元数据清单（`files` 包含 `zteplus.xz`、`zteplus-lite-arm5.xz`、`zteplus-lite-arm64.xz` 与全部工具箱产物） | `ZTEPlus-Tool` 核验内联 `manifest_signature`（V1）与存在 V2 字段时的 `manifest_signature_v2`（V2）；哈希已纳入 `SHA256SUMS.txt` |
| 5 | `manifest.json.sig` | `manifest.json` 规范载荷（`ZTEPLUS-MANIFEST-V1`）独立 Ed25519 Base64 签名文件（供外部独立核验；`ZTEPlus-Tool` 不读取该独立文件） | Ed25519 验签（与内联 `manifest_signature` 一致）；哈希已纳入 `SHA256SUMS.txt` |
| 6 | `ZTEPlus-LICENSES-<tag>.tar.gz` | 全套许可证合规包（含 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`SOURCE-OFFER.md`、`web-licenses.txt`、`geist-license.txt`、`dropbear-LICENSE.txt`、`LICENSE-musl-MIT.txt`、`mozilla-ca-MPL-2.0.txt`、`golang-x-BSD-3-Clause.txt`） | 哈希见 `SHA256SUMS.txt` |
| 7 | `ZTEPlus-Tool-windows-amd64.exe` | Windows x86_64 工具箱（GUI + `--cli` + `ctl`/`mcp`，内嵌 Dropbear 2026.94 与 `musl libc` 静态资产） | 哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 8 | `ZTEPlus-Tool-darwin-arm64.zip` | macOS Apple Silicon 工具箱启动包 | 哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 9 | `ZTEPlus-Tool-darwin-amd64.zip` | macOS Intel 工具箱启动包 | 哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 10 | `ZTEPlus-Tool-linux-amd64` | Linux x86_64 静态工具箱 | 哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 11 | `ZTEPlus-Tool-linux-arm64` | Linux ARM64 静态工具箱 | 哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 12 | `ZTEPlus-Tool-android-arm64.apk` | Android ARM64 (API 26+) 正式签名工具箱应用（手动 `workflow_dispatch` 未配置签名密钥时改名为 `ZTEPlus-Tool-android-debug-preview.apk` 并仅产预览产物） | 正式 tag 发布强制要求 Release Keystore 签名（`apksigner` 校验 fail-closed），哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 13 | `ZTEPlus-Tool-ios-arm64.ipa` | iOS 16.0+ ARM64 未签名工具箱应用（SideStore / AltStore / TrollStore 自签安装，内嵌 Go `c-archive` `ZTEPlusCore.xcframework`） | 未签名 IPA 校验 fail-closed（无个人签名与 Team ID），哈希见 `SHA256SUMS.txt` 与 `manifest.json` |
| 14 | `SHA256SUMS.txt` | 上述全部 **13** 个发布文件（含 `manifest.json` 与 `manifest.json.sig`，仅排除自身）的统一 SHA-256 校验汇总清单 | `sha256sum -c SHA256SUMS.txt` |

> 正式 tag 推送（`push` `v*`）强制先通过全套 CI 门禁（`release_mode: true`）、仅在最终 `publish-release` 作业授予 `contents: write` 权限，并拒绝覆盖已发布的非草稿 Release；手动 `workflow_dispatch` 默认 `publish_release: false`（仅上传预览产物）。

---

## 6. 已知许可证风险

1. **`ca-certificates.crt` 使用 MPL-2.0**：内嵌于 `ZTEPlus-Tool`，依据 MPL-2.0 §3.3 与 GPL-3.0 Larger Work 兼容，须保留 MPL-2.0 声明与来源说明。
2. **Peter Lowe 域名过滤列表（`pgl.yoyo.org`）为非商业许可（McRae GPL v4.r53）**：禁止用于商业盈利分发；本项目仅在预设清单中保留链接，绝不静态打包该列表内容。
3. **`socat` 为 GPL-2.0**：若随包分发 `net-socat-relay` 的 `socat` 二进制，须同时提供其源码指针与 GPL-2.0 全文。
4. **公开版本不捆绑第三方转发核心与 `.mrs` 分流规则**：避免带入无关上游代码、复杂许可证矩阵与合规风险。

---

## 7. 更新流程

1. 任何依赖、内嵌资产或预设上游清单升级必须先同步本文件与 [`SOURCE-OFFER.md`](SOURCE-OFFER.md)；
2. `REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v`（Python 3.10+，CI 基线 Python 3.12）必须全绿；
3. 发布前检查仓库与文档中无私钥或占位符泄漏；
4. 同步更新 `docs/ROADMAP.md` 与发行说明。
