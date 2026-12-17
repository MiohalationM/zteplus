# 源码提供与可复现构建（SOURCE OFFER）

> 本文件是 `ZTEPlus` 发布物（`zteplus.xz`、`.cpk` 插件、面板资源等）的 **GPL-3.0
> 对应源码（Corresponding Source）获取说明**，随每个发行版更新。
>
> 本项目整体以 **GNU GPL v3.0** 发布，完整许可证见仓库根 [`LICENSE`](LICENSE)。
> 任何收到二进制发布物的用户，都可按本文件列出的仓库、提交哈希与构建脚本取得对应源码。

---

## 1. 发布物与源码坐标

| 发布物 | 上游仓库 | 锁定提交 / 标签 | 许可证 | 构建脚本 / 来源 |
|---|---|---|---|---|
| `zteplus.xz`（路由器控制面） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0 | 本仓库 `src/zteplus/`（纯 Go 标准库 16 个内部包，见 §2.1） |
| `ZTEPlus-Tool`（四端工具箱：Windows / macOS / Linux / Android，不含 iOS） | <https://github.com/MiohalationM/zteplus> | 随各 Release tag 锁定 | GPL-3.0（依赖 `golang.org/x/crypto` BSD-3-Clause；内嵌下述 `dropbear.gz`、`china-ip.mrs` 与 `ca-certificates.crt`） | 本仓库 `companion/`（见 §2.5） |
| `companion/core/workflow/assets/dropbear.gz`（工具箱内嵌 Dropbear 2026.94 离线 SSH 引导二进制） | <https://github.com/mkj/dropbear> | Dropbear `2026.94`（raw ELF `191,020 B`，SHA-256 `5951a6d5d820cb906728b6f6c98e63e387b328294fa66d313c08a414f1fdbeca`；gzip `104,648 B`） | MIT-style | `go:embed` 打入 `ZTEPlus-Tool` 用于离线引导 `/Plugin/ssh32/`（**不打包入路由器 `zteplus.xz`**） |
| `companion/core/workflow/assets/china-ip.mrs`（工具箱内嵌大陆 IP 初始规则） | <https://github.com/MetaCubeX/meta-rules-dat> | commit `113ba83fab9e7ac20a4ea7608764270ec7baa662`（`geo/geoip/cn.mrs`，`24,832 B`） | GPL-3.0 | `go:embed` 打入 `ZTEPlus-Tool`（`zteplus.xz` 不静态打包） |
| `companion/core/workflow/assets/ca-certificates.crt`（工具箱内嵌根证书包） | <https://curl.se/docs/caextract.html>（源自 Mozilla NSS CA Bundle） | 随本仓库锁定文件（`167,431 B`） | MPL-2.0 | `go:embed` 打入 `ZTEPlus-Tool`，用于补齐 BE5100 原厂缺失的 `/etc/ssl` |
| `meow-rs.xz`（默认核心 0.31.1，CI 自动随 Release 附带） | <https://github.com/meow-rs/meow-rs> | `8795f507d2785c03573b8b45e3d9910d2634c0c1`（tag `Prerelease-Alpha`） | MIT | [`.github/workflows/release.yml`](.github/workflows/release.yml)（`build-core`）与 [`tools/build_meow_arm64.sh`](tools/build_meow_arm64.sh) |
| `mihomo-lite.xz`（备选核心 v1.19.34） | <https://github.com/MetaCubeX/mihomo> | tag `v1.19.34` → commit `0455d0d28c4526937380505153e65a843d8612e8`（`Meta` 分支） | GPL-3.0 | `Meta` 分支 + §2.2 参数 |
| `panel/`（zashboard v3.30.0） | <https://github.com/Zephyruso/zashboard> | tag `v3.30.0`，资产 `dist-no-fonts.zip` | MIT | 官方 Release 资产（见 §2.3） |
| 嵌入式前端（Preact 等） | 见 §3 | 见 §3 | MIT / ISC / OFL-1.1 | `web/` + Vite（见 §2.4） |
| `ZTEPlus-LICENSES-<tag>.tar.gz`（完整许可证合规包） | 本仓库 + 上游锁定提交 | 随各 Release tag 同步打包 | GPL-3.0 / MIT / ISC / BSD-3-Clause / MPL-2.0 / OFL-1.1 | [`.github/workflows/release.yml`](.github/workflows/release.yml) 聚合根 `LICENSE`、`THIRD_PARTY_NOTICES.md`、`SOURCE-OFFER.md`、前端许可证、`meow-rs-LICENSE` 与 [`docs/licenses/`](docs/licenses/) |

> `deploy/` 目录（dropbear 运行时、mihomo 本机构建产物等）默认 **不入库**；它们不是本项目
> 的原创源码，许可证与上游获取方式见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

---

## 2. 可复现构建命令

所有设备侧二进制均为 **静态 AArch64（`aarch64-unknown-linux-musl` 或 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64`）**，无 `PT_INTERP`。

### 2.1 `ZTEPlus`（GPL-3.0）

```bash
git clone https://github.com/MiohalationM/zteplus
cd zteplus

# （可选）若修改了前端源码，先重新生成嵌入式静态资源 src/zteplus/web/dist/
(cd web && npm ci && npm test && npm run build)

# 1. 编译纯静态 ARM64 ELF（纯标准库零第三方依赖，16 个内部包）
cd src/zteplus
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath \
  -ldflags "-s -w \
    -X main.buildVersion=1.0.0 \
    -X main.buildCommit=$(git rev-parse --short HEAD) \
    -X zteplus/internal/clock.BuildEpochUnix=$(date +%s)" \
  -o ../../dist/zteplus .

# 2. （官方 Release 可选）在压缩前向原始 ELF 末尾追加 80 字节内嵌 Ed25519 签名尾标：
#    "ZTEPSIG1" (8 B) + Ed25519_Sign(priv, raw_elf) (64 B) + "ZTEPSIG1" (8 B)
#    路由器自更新（在线与离线单文件上传）均使用内置公钥 BuiltinReleasePublicKey 自动验签；
#    社区分支可通过 -ldflags "-X zteplus/internal/app.BuiltinReleasePublicKey=<base64公钥>" 替换为自有公钥。
#    完整签发流程见 .github/workflows/release.yml。

# 3. 使用 CRC32 校验压缩（BE5100 原厂 BusyBox xzcat 硬性要求 --check=crc32）
xz -9e --lzma2=dict=4MiB --check=crc32 -c ../../dist/zteplus > ../../dist/zteplus.xz
(cd ../../dist && sha256sum zteplus zteplus.xz)
```

* **v1.0.0 实测体积**：`zteplus.xz ≈ 3.33 MiB`（含嵌入式 Web UI `≈ 191 KiB` gzip / 最大单 JS `≈ 69 KiB`、80 万级去广告引擎、路由器内置配置快照、29 工具 Streamable HTTP MCP 服务端、按需抓包 `netcap` 与 SideStore TUN 反射器；早期最小原型为 `2.47 MiB`）。

### 2.2 `mihomo` v1.19.34 lowmem（GPL-3.0）

```bash
git clone https://github.com/MetaCubeX/mihomo
cd mihomo
git checkout 0455d0d28c4526937380505153e65a843d8612e8   # tag v1.19.34, Meta branch

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -tags "with_low_memory" \
  -ldflags "-s -w -X github.com/metacubex/mihomo/constant.Version=v1.19.34" \
  -o mihomo-lite .

xz -9 --check=crc32 --lzma2=preset=9e,dict=4MiB -c mihomo-lite > mihomo-lite.xz
sha256sum mihomo-lite mihomo-lite.xz
```

### 2.3 `zashboard` v3.30.0（MIT）

```bash
curl -LO https://github.com/Zephyruso/zashboard/releases/download/v3.30.0/dist-no-fonts.zip
unzip -q dist-no-fonts.zip -d panel
find panel -type f \( -name '*.html' -o -name '*.js' -o -name '*.css' \
  -o -name '*.svg' -o -name '*.json' -o -name '*.webmanifest' \) \
  -exec gzip -9 -k -f {} \;
```

`ZTEPlus` 的 `/panel/` 处理器优先返回 `<file>.gz`（`Content-Encoding: gzip`）。

### 2.4 嵌入式前端（`src/zteplus/web/dist/`）

```bash
cd web
npm ci
npm test             # 7 个测试文件 / 38 项单元测试
npm run build        # tsc --noEmit && vite build
```

产物输出至 `src/zteplus/web/dist/`（v1.0.0 总 gzip `≈ 185 KiB` ≤ `250 KiB`，最大单 JS `≈ 93 KiB` ≤ `100 KiB`），由 Go `embed` 打包。第三方许可证全文随产物保存在：

* [`src/zteplus/web/dist/licenses.txt`](src/zteplus/web/dist/licenses.txt)
* [`src/zteplus/web/dist/geist-license.txt`](src/zteplus/web/dist/geist-license.txt)

### 2.5 四端工具箱 `ZTEPlus-Tool`（`companion/`，不含 iOS）

工具箱统一覆盖 **Windows (`amd64`)、macOS (`arm64` / `amd64` `.app.zip`)、Linux (`amd64` / `arm64`)、Android (`arm64` APK)** 四个平台（明确不支持 iOS），与 `.github/workflows/release.yml` 保持一致：

```bash
VERSION="1.0.0"
LDFLAGS="-s -w -X main.buildVersion=${VERSION}"
mkdir -p dist /tmp/companion-darwin

# 1. Windows amd64
(cd companion && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-windows-amd64.exe ./cmd/zteplus-tool)

# 2. macOS arm64 & amd64（经 package-macos-app.sh 封装为可双击 .app.zip）
(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o /tmp/companion-darwin/ZTEPlus-Tool-darwin-arm64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/companion-darwin/ZTEPlus-Tool-darwin-arm64 \
  dist/ZTEPlus-Tool-darwin-arm64.app.zip "${VERSION}" arm64

(cd companion && CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o /tmp/companion-darwin/ZTEPlus-Tool-darwin-amd64 ./cmd/zteplus-tool)
bash companion/scripts/package-macos-app.sh \
  /tmp/companion-darwin/ZTEPlus-Tool-darwin-amd64 \
  dist/ZTEPlus-Tool-darwin-amd64.app.zip "${VERSION}" amd64

# 3. Linux amd64 & arm64
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-linux-amd64 ./cmd/zteplus-tool)
(cd companion && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags "${LDFLAGS}" \
  -o ../dist/ZTEPlus-Tool-linux-arm64 ./cmd/zteplus-tool)

# 4. Android arm64 APK（需 JDK 17、Gradle 8.11.1、Android SDK/NDK；自动调用 gomobile bind 并还原 go.mod/go.sum）
bash companion/scripts/build-android.sh dist/ZTEPlus-Tool-android-arm64.apk "${VERSION}"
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

## 5. 校验

```bash
# GitHub Releases 正式签发全部 20 个发布文件（含自动构建的 meow-rs.xz、manifest.json.sig 与
# ZTEPlus-LICENSES-<tag>.tar.gz，见 THIRD_PARTY_NOTICES.md §5.1）中的压缩包与二进制均附带 .sha256
sha256sum -c dist/release/*.sha256

# 路由器自更新时会自动核验 zteplus.xz 内嵌 80 字节 Ed25519 签名尾标（ZTEPSIG1）
# 及在线 manifest.json 的 signature / sha256 字段；
# 工具箱 ZTEPlus-Tool 会进一步核验 manifest.json 的 manifest_signature（及独立 manifest.json.sig）
# 覆盖完整的 ZTEPLUS-MANIFEST-V1 规范载荷（含 zteplus.xz 与 meow-rs.xz 的 SHA-256 与下载地址）

# .cpk 插件必须能用发布者公钥离线验签
python tools/cpk_pack.py verify dist/<plugin>.cpk \
  --pub-key keys/cpk_ed25519.b64 --require-signature
```

`THIRD_PARTY_NOTICES.md` 是完整的第三方许可证索引；本文件只负责 GPL 对应源码的获取路径。
