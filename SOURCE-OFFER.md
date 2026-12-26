# 源码提供与可复现构建（SOURCE OFFER）

> 本文件是 `ZTEPlus` 发布物（`zteplus.xz`、`zteplus-lite-arm5.xz`、`zteplus-lite-arm64.xz`、`ZTEPlus-Tool` 等）的 **GPL-3.0
> 对应源码（Corresponding Source）获取说明**，随每个发行版更新。
>
> 本项目整体以 **GNU GPL v3.0** 发布，完整许可证见仓库根 [`LICENSE`](LICENSE)。
> 公开版本（目标基线 **`v2.0.0`**）为纯净合规发行版：**不分发原厂固件镜像、闭源二进制或任何第三方转发核心，不挂返利链接**；路由器自更新清单与 Ed25519 验签均锚定 GitHub Releases（静态门户 `zteplus.org` 仅提供文档、机型查询与下载引导）。
> 任何收到二进制发布物的用户，都可按本文件列出的仓库、提交哈希与构建脚本取得对应源码。

---

## 1. 发布物与源码坐标

| 发布物 | 上游仓库 | 锁定提交 / 标签 | 许可证 | 构建脚本 / 来源 |
|---|---|---|---|---|
| `zteplus.xz`（路由器控制面） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0 | 本仓库 `src/zteplus/`（纯 Go 标准库零第三方依赖，见 §2.1） |
| `zteplus-lite-arm5.xz`（`ZTEPlus-Lite Beta` 轻量守护，面向无 `/Plugin` 软浮点机型如 `ZXHN E2631`） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0 | 本仓库 `src/zteplus/cmd/zteplus-lite/`（纯 Go 标准库零第三方依赖，`GOARCH=arm GOARM=5` 静态编译，`xz --lzma2=dict=2MiB --check=crc32` ≤ `1.65 MiB`） |
| `zteplus-lite-arm64.xz`（`ZTEPlus-Lite Beta` 轻量守护，面向无 `/Plugin` ARM64 机型如 `ZXSLC SR6110`） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0 | 本仓库 `src/zteplus/cmd/zteplus-lite/`（纯 Go 标准库零第三方依赖，`GOARCH=arm64` 静态编译，`xz --lzma2=dict=2MiB --check=crc32` ≤ `1.65 MiB`） |
| `ZTEPlus-Tool`（全平台工具箱：Windows / macOS / Linux / Android / iOS） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0（依赖 `golang.org/x/crypto` BSD-3-Clause；内嵌下述 `dropbear.gz`、`dropbear-arm64.xz`、`dropbear-arm5.xz` 与 `ca-certificates.crt`） | 本仓库 `companion/`（见 §2.3） |
| `companion/core/workflow/assets/dropbear.gz`（工具箱内嵌 Dropbear 2026.94 离线 SSH 引导二进制，ARM32 `/Plugin` 机型） | <https://github.com/mkj/dropbear> | Dropbear `2026.94`（raw ELF `191,020 B`，SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`；gzip `104,648 B`） | MIT-style | `go:embed` 打入 `ZTEPlus-Tool` 用于离线引导 `/Plugin/ssh32/`（**不打包入路由器 `zteplus.xz`**） |
| `companion/core/workflow/assets/dropbear-arm64.xz`（工具箱内嵌 Dropbear 2026.94 + 静态链接 `musl libc` AArch64 离线 SSH 引导二进制，如 `ZXSLC SR7011`） | <https://github.com/mkj/dropbear> · <https://musl.libc.org/>（随 Zig `0.17.1` 工具链静态链接） | Dropbear `2026.94`（raw ELF `350,424 B`，SHA-256 `a7cfc231779dc808c497500844fb98ec12757e4d41a039f8821d5c83e6de96df`；xz `153,616 B` / `150.0 KiB`，SHA-256 `eb18b4da9f55672bb9e20d4ed2fbaa9a8bd2de84c208d553ce30ab8ac0421716`） | MIT-style（Dropbear）+ MIT（`musl libc`，见 [`docs/licenses/LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)） | 由 [`tools/build_dropbear_arm64.sh`](tools/build_dropbear_arm64.sh) 可复现构建（`aarch64-linux-musl -mcpu=generic`，纯 LZMA2 + CRC32，零 `PT_INTERP`），`go:embed` 打入 `ZTEPlus-Tool` |
| `companion/core/workflow/assets/dropbear-arm5.xz`（工具箱内嵌 Dropbear 2026.94 + 静态链接 `musl libc` 软浮点离线 SSH 引导二进制，`ZTEPlus-Lite Beta`） | <https://github.com/mkj/dropbear> · <https://musl.libc.org/>（随 Zig `0.17.1` 工具链静态链接） | Dropbear `2026.94`（raw ELF `314,064 B`，SHA-256 `174c43b13e1ad85291ba97eab1dd38861aa0ae78731997c0bf8c5588687ca41e`；xz `135,392 B` / `132.2 KiB`，SHA-256 `9e3a83e352f828fafd0b01bfbb4f5ab6dedda38fb17ff83decffc48b25ca7559`） | MIT-style（Dropbear）+ MIT（`musl libc`，见 [`docs/licenses/LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)） | 由 [`tools/build_dropbear_arm5.sh`](tools/build_dropbear_arm5.sh) 可复现构建（`arm-linux-musleabi -mcpu=generic+v6+soft_float`，零 VFP/NEON），`go:embed` 打入 `ZTEPlus-Tool` |
| `companion/core/workflow/assets/ca-certificates.crt`（工具箱内嵌根证书包） | <https://curl.se/docs/caextract.html>（源自 Mozilla NSS CA Bundle） | 随本仓库锁定文件（`167,431 B`） | MPL-2.0 | `go:embed` 打入 `ZTEPlus-Tool`，用于补齐中兴原厂 ROM 缺失的 `/etc/ssl` |
| 嵌入式前端（Preact 等） | 见 §3 | 见 §3 | MIT / ISC / OFL-1.1 | `web/` + Vite（见 §2.2） |
| `ZTEPlus-LICENSES-<tag>.tar.gz`（完整许可证合规包） | 本仓库 + 上游锁定文本 | 随各 Release tag 同步打包 | GPL-3.0 / MIT / ISC / BSD-3-Clause / MPL-2.0 / OFL-1.1 | [`.github/workflows/release.yml`](.github/workflows/release.yml) 聚合根 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`SOURCE-OFFER.md`、前端许可证与 [`docs/licenses/`](docs/licenses/)（含 `LICENSE-musl-MIT.txt`） |

---

## 2. 可复现构建命令

所有设备侧二进制均为 **纯静态 ELF**（`CGO_ENABLED=0`），无 `PT_INTERP`。

### 2.1 `ZTEPlus` 与 `ZTEPlus-Lite (Beta)`（GPL-3.0）

```bash
git clone https://github.com/MiohalationM/zteplus
cd zteplus

# （可选）若修改了前端源码，先重新生成嵌入式静态资源 src/zteplus/web/dist/
(cd web && npm ci && npm test && npm run build)

# 1. 编译纯静态 ARM64 ELF（纯标准库零第三方依赖）
cd src/zteplus
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath \
  -ldflags "-s -w \
    -X main.buildVersion=2.0.0 \
    -X main.buildCommit=$(git rev-parse --short HEAD) \
    -X zteplus/internal/clock.BuildEpochUnix=$(date +%s)" \
  -o ../../dist/zteplus .

# 编译 ARMv5 软浮点与 ARM64 两版 ZTEPlus-Lite (Beta)
LITE_VERSION="$(tr -d '\r\n' < cmd/zteplus-lite/VERSION)"
LITE_FLAGS="-s -w -X main.Version=$LITE_VERSION -X main.BuildEpochUnix=$(date +%s)"
CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 \
  go build -trimpath -ldflags "$LITE_FLAGS" -o ../../dist/zteplus-lite-arm5 ./cmd/zteplus-lite
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "$LITE_FLAGS" -o ../../dist/zteplus-lite-arm64 ./cmd/zteplus-lite

# 2. 官方 Release 在压缩前向原始 ELF 末尾追加 80 字节内嵌 Ed25519 签名尾标：
#    "ZTEPSIG1" (8 B) + Ed25519_Sign(priv, raw_elf) (64 B) + "ZTEPSIG1" (8 B)
#    路由器自更新（在线与离线单文件上传）均使用内置公钥 BuiltinReleasePublicKey 自动验签；
#    社区分支可通过 -ldflags "-X zteplus/internal/app.BuiltinReleasePublicKey=<base64公钥>" 替换为自有公钥。
#    完整签发流程见 .github/workflows/release.yml。

# 3. 使用 CRC32 校验压缩（原厂 BusyBox xzcat 硬性要求 --check=crc32）
xz -9e --lzma2=dict=4MiB --check=crc32 -c ../../dist/zteplus > ../../dist/zteplus.xz
xz -9 --lzma2=dict=2MiB --check=crc32 -c ../../dist/zteplus-lite-arm5 > ../../dist/zteplus-lite-arm5.xz
xz -9 --lzma2=dict=2MiB --check=crc32 -c ../../dist/zteplus-lite-arm64 > ../../dist/zteplus-lite-arm64.xz
(cd ../../dist && sha256sum zteplus zteplus.xz zteplus-lite-arm5 zteplus-lite-arm5.xz zteplus-lite-arm64 zteplus-lite-arm64.xz)
```

* 静态 Dropbear 资产分别由 [`tools/build_dropbear_arm5.sh`](tools/build_dropbear_arm5.sh) 与 [`tools/build_dropbear_arm64.sh`](tools/build_dropbear_arm64.sh) 经 Zig `0.17.1` + `SOURCE_DATE_EPOCH` + `-Wl,--build-id=none` 可复现构建（静态链接 `musl libc`，许可证原文见 [`docs/licenses/LICENSE-musl-MIT.txt`](docs/licenses/LICENSE-musl-MIT.txt)）。

### 2.2 嵌入式前端（`src/zteplus/web/dist/`）

```bash
cd web
npm ci
npm test
npm run build        # tsc --noEmit && vite build
```

产物输出至 `src/zteplus/web/dist/`（预算总 gzip `≤ 250 KiB`，最大单 JS chunk `≤ 100 KiB`），由 Go `embed` 打包。CI 强制执行 `git diff --exit-code -- src/zteplus/web/dist` 与未跟踪文件检查，保证构建产物与仓库提交完全同步。第三方许可证全文随产物保存在：

* [`src/zteplus/web/dist/licenses.txt`](src/zteplus/web/dist/licenses.txt)
* [`src/zteplus/web/dist/geist-license.txt`](src/zteplus/web/dist/geist-license.txt)

### 2.3 全平台工具箱 `ZTEPlus-Tool`（`companion/`）

工具箱统一覆盖 **Windows (`amd64`)、macOS (`arm64` / `amd64` `.zip` 启动包)、Linux (`amd64` / `arm64`)、Android (`arm64` APK)、iOS (`arm64` 未签名 IPA)** 五个平台，与 `.github/workflows/release.yml` 保持一致：

```bash
VERSION="2.0.0"
LDFLAGS="-s -w -X main.buildVersion=${VERSION}"
mkdir -p dist /tmp/companion-darwin

# 1. Windows amd64
(cd companion && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-windows-amd64.exe ./cmd/zteplus-tool)

# 2. macOS arm64 & amd64（经 package-macos-app.sh 封装为启动包 .zip）
(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o /tmp/companion-darwin/ZTEPlus-Tool-darwin-arm64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/companion-darwin/ZTEPlus-Tool-darwin-arm64 \
  dist/ZTEPlus-Tool-darwin-arm64.zip "${VERSION}" arm64

(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o /tmp/companion-darwin/ZTEPlus-Tool-darwin-amd64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/companion-darwin/ZTEPlus-Tool-darwin-amd64 \
  dist/ZTEPlus-Tool-darwin-amd64.zip "${VERSION}" amd64

# 3. Linux amd64 & arm64
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-linux-amd64 ./cmd/zteplus-tool)
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-linux-arm64 ./cmd/zteplus-tool)

# 4. Android arm64 APK（需 JDK 17、Gradle 8.11.1、Android SDK/NDK；自动调用 gomobile bind 并还原 go.mod/go.sum）
bash companion/scripts/build-android.sh dist/ZTEPlus-Tool-android-arm64.apk "${VERSION}"

# 5. iOS arm64 未签名 IPA（需 macOS + Xcode + XcodeGen；Go c-archive + XCFramework）
bash companion/scripts/build-ios.sh dist/ZTEPlus-Tool-ios-arm64.ipa "${VERSION}"
```

---

## 3. 嵌入式前端第三方组件

| 组件 | 版本 | 许可证 | 许可证全文 |
|---|---|---|---|
| Preact | 10.29.8 | MIT | `src/zteplus/web/dist/licenses.txt` |
| `preact-compat` / `preact-hooks` / `jsx-runtime` | 见 licenses.txt | MIT | 同上 |
| `lucide-preact` | 0.562.0 | ISC（图标部分含 Feather MIT） | 同上 |
| `@fontsource-variable/geist` | 5.2.5 | SIL OFL-1.1 | `src/zteplus/web/dist/geist-license.txt` |

---

## 4. 如何取得对应源码

1. **在线获取（推荐）**：按 §1 的仓库 URL 与提交哈希 `git clone` + `git checkout`。
2. **离线源码包**：发布者应在每个发行版旁提供 `zteplus-src-<version>.tar.gz`（或 GitHub 自动生成的 tag 源码归档），内容为 `git archive --format=tar.gz <commit>` 的完整仓库快照，并附 SHA-256 校验。
3. **GPL-3.0 书面要约**：若发布物以物理介质分发，发布者应同时提供有效期不少于三年的
   书面源码要约，说明按本文件 §1 获取源码的方式与费用（不超过实际分发成本）。

源码获取请求可提交到项目仓库 Issues：<https://github.com/MiohalationM/zteplus/issues>。

---

## 5. 校验与签名说明

```bash
# GitHub Releases 正式签发共 14 个发布文件（见 THIRD_PARTY_NOTICES.md §5.1）。
# SHA256SUMS.txt 覆盖其余全部 13 个文件（含 manifest.json 与 manifest.json.sig）。
(cd dist/release && sha256sum -c SHA256SUMS.txt)
```

各产物分别验签。

1. **路由器自更新（`zteplus.xz` / `zteplus-lite-arm5.xz` / `zteplus-lite-arm64.xz`）**：核验压缩前写入 ELF 末尾的 80 字节 `ZTEPSIG1` Ed25519 签名尾标，以及在线 `manifest.json` 中的 `signature` 与 `sha256` 字段。
2. **`ZTEPlus-Tool` 客户端验签**：读取并核验 `manifest.json` 内联的 **`manifest_signature`**（覆盖 `ZTEPLUS-MANIFEST-V1` 规范载荷）；当清单包含 V2 扩展字段（`lite_version` / 文件项 `version` / `manifest_signature_v2`）时，同步强制核验内联 **`manifest_signature_v2`**（覆盖 `ZTEPLUS-MANIFEST-V2` 规范载荷）。**`ZTEPlus-Tool` 不读取独立的 `manifest.json.sig` 文件。**
3. **独立签名文件 `manifest.json.sig`**：保存与内联 `manifest_signature` 相同的 `ZTEPLUS-MANIFEST-V1` Ed25519 Base64 签名，供第三方脚本或人工独立验签使用，且其 SHA-256 已纳入 `SHA256SUMS.txt`。
4. **官方独立插件**：5 款官方插件均在各自独立仓库发布（MIT 协议）并附带独立 Ed25519 公钥 `zteplus-official-plugins.pub`，不打入主仓 Release 与宿主自动更新清单。

`THIRD_PARTY_NOTICES.md` 是完整的第三方许可证索引；本文件只负责 GPL 对应源码的获取路径。
