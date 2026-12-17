# Tier-2 扩展插件（`.cpk`）

本目录存放 `zteplus` 的 **Tier-2 按需扩展插件**规范描述文件。它们**不是**安装包，
而是可直接 `pack` 成 `.cpk` 的源描述（`manifest.json` + `ui-schema.json` + `README.md`），
配合静态 aarch64 二进制即可生成可安装包。

> 设计依据：[`docs/PLUGIN-DESIGN.md`](../docs/PLUGIN-DESIGN.md) §2（`.cpk` 五道门禁）与 §5（NAS 预留清单）。
> 设备侧解析器：[`src/zteplus/internal/plugins`](../src/zteplus/internal/plugins)。
> PC 侧打包器：[`tools/cpk_pack.py`](../tools/cpk_pack.py)。

---

## 1. `.cpk` 包结构

`.cpk` 是一个 **gzip 压缩的 tar**，只允许 4 个顶层普通文件（无目录、无 `./` 前缀）：

| 成员 | 必需 | 上限 | 说明 |
|---|---|--:|---|
| `manifest.json` | ✅ | 64 KiB | 插件元数据（见 §2） |
| `ui-schema.json` | ✅ | 128 KiB | 声明式配置表单（见 §3），前端自动渲染，插件 0 前端体积 |
| `payload.xz` | ✅ | 16 MiB | 压缩后的 **静态 aarch64 ELF**（`xz` `dict=4 MiB`，ROM `xzcat` 可解） |
| `signature.sig` | 发布必需 | 4 KiB | 对规范化签名的 Ed25519 原始 64 字节签名 |

整个 `.cpk` 文件 ≤ 16 MiB；解压后二进制 ≤ 32 MiB。

### 1.1 `manifest.json`

```json
{
  "id": "vpn-wireguard",
  "name": "WireGuard 远程回家",
  "version": "1.0.2",
  "firmware_min": "V1.0.0.4B8.8000",
  "arch": "aarch64",
  "memory_mb": 12,
  "entry": "bin",
  "autostart": true,
  "binary_sha256": "<64 hex，pack 会自动填写>"
}
```

* `id`：`^[a-z0-9][a-z0-9-]{1,31}$`，安装后目录名即 `id`；
* `version`：`^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$`；
* `arch`：**必须 `aarch64`**；
* `entry`：安装目录内的**纯文件名**（不能含 `/`），设备解压后固定命名为 `bin`；
* `ports`：声明式端口占用，用于冲突门禁；
* `binary_sha256`：**解压后**二进制的 SHA-256（不是 `payload.xz`）。

### 1.2 `ui-schema.json`

```json
{
  "version": 1,
  "title": "WireGuard 远程回家",
  "sections": [
    {"id": "tunnel", "title": "隧道", "fields": [
      {"key": "listen_port", "label": "监听端口", "type": "number", "min": 1024, "max": 65535, "default": 51820}
    ]}
  ]
}
```

字段类型仅 `text` / `password` / `multiline` / `number` / `boolean` / `select`；
`key` 必须匹配 `^[a-z][a-z0-9_]{0,31}$` 且全局唯一；`select` 必须给出 `options`；
`password`（或 `secret: true`）字段由后端自动脱敏并在回写时保留原值。

---

## 2. 五道安装门禁

`zteplus` 在安装时按顺序执行，任一失败返回 `409 install_rejected`：

| 门禁 | 检查内容 |
|---|---|
| **arch** | `firmware_min` ≤ 当前固件；ELF64 **AArch64** 且 **`PT_INTERP` 数量 = 0**（纯静态） |
| **space** | 安装后 `/Plugin` 剩余 ≥ **2.5 MiB**（JFFS2 GC 红线） |
| **memory** | 已启用插件 `memory_mb` 之和 + 新插件 ≤ 上限（默认 128 MiB） |
| **conflict** | 端口与保留服务冲突（`:9099`、`:9090/:7890/:7892/:1053/:1054/:1055`、`dnsmasq :53`、`uuplugin 14554/16363`、`custom_webd 8085/8086`），以及与已装插件的端口/`conflicts`/`requires` 冲突 |
| **integrity** | `payload.xz` 解压上限、`binary_sha256` 匹配、可选 Ed25519 签名（发布模式强制） |

> 打包器 `cpk_pack.py` 在 `pack` 时**提前**执行 arch / manifest / schema / xz 往返 / 自校验，
> 因此不会产出会被设备拒绝的包。

---

## 3. Ed25519 签名（发布必需）

签名对象是 **精确的规范化字节串**（与 `plugins.CanonicalSigningPayload` 一致）：

```
"cpk-v1\n" + sha256(manifest.json) + "\n" + sha256(ui-schema.json) + "\n" + sha256(payload.xz) + "\n"
```

哈希以**小写十六进制**表示，末尾带一个换行。签名是对该字符串的原始 64 字节 Ed25519 签名，
写入 `signature.sig`。

```bash
# 1) 一次性生成签名密钥（每个发布者/每个用户唯一，切勿共用私钥）
python tools/cpk_pack.py keygen --out-priv keys/cpk_ed25519 --out-pub keys/cpk_ed25519.b64

# 2) 打包并签名
python tools/cpk_pack.py pack \
  --manifest plugins/vpn-wireguard/manifest.json \
  --ui-schema plugins/vpn-wireguard/ui-schema.json \
  --binary build/vpn-wireguard \
  --out dist/vpn-wireguard-1.0.2.cpk \
  --sign-key keys/cpk_ed25519

# 3) 离线校验（含签名）
python tools/cpk_pack.py verify dist/vpn-wireguard-1.0.2.cpk \
  --pub-key keys/cpk_ed25519.b64 --require-signature
```

设备侧信任公钥：把 `keygen` 打印的 base64 公钥填入
`/Plugin/zteplus/config/config.json`：

```json
{ "auth": { "trusted_ed25519_keys": ["<base64 32 字节公钥>"], "require_signature": true } }
```

`python tools/zteplus_setup.py install --trusted-cpk-key <base64 公钥>` 会自动写入这一项。

---

## 4. 构建一个 NAS 插件

```bash
# 例：WireGuard（boringtun / wireguard-go，MIT/BSD）
git clone https://github.com/cloudflare/boringtun && cd boringtun
cargo build --release --target aarch64-unknown-linux-musl
# 或 wireguard-go: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w"

# 确认是纯静态 aarch64（PT_INTERP=0）
python tools/cpk_pack.py inspect dist/vpn-wireguard-1.0.2.cpk
```

**硬性要求**

1. **纯静态**：不得依赖 `ld-linux`；`PT_INTERP` 必须为 0（否则 arch 门禁拒绝）。
2. **体积**：`payload.xz` ≤ 16 MiB，且给 `/Plugin` 留 ≥ 2.5 MiB。
3. **内存**：`memory_mb` 要保守估计常驻 RSS，受 cgroup v1 限额保护。
4. **端口**：只能用非保留端口，并在 `ports` 中声明。
5. **无状态**：运行态写 `/var/run/zteplus/plugins/<id>/`（tmpfs），**禁止写闪存**。
6. **配置**：从环境变量 `ZTEPLUS_PLUGIN_CONFIG` 读取 JSON 配置路径（后端注入）。

---

## 5. 目录索引

| 目录 | 插件 ID | 底层组件 | 预估 `xz` | 用途 |
|---|---|---|--:|---|
| [`vpn-wireguard/`](vpn-wireguard/) | `vpn-wireguard` | `boringtun` / `wireguard-go` | ~1.8 MiB | 手机 5G 经家庭公网 IPv6 直连回家 |
| [`net-socat-relay/`](net-socat-relay/) | `net-socat-relay` | `socat` / `realm` | ~0.5 MiB | 公网 IPv6 端口转发到仅 IPv4 的 NAS/监控 |
| [`http-gateway/`](http-gateway/) | `http-gateway` | 自研 Go HTTPS 反代 + ACME | ~2.3 MiB | 给 NAS/HA 配独立 HTTPS 域名并自动续期 |
| [`net-iperf3-diag/`](net-iperf3-diag/) | `net-iperf3-diag` | `iperf3` | ~0.55 MiB | 局域网 NAS 千兆/Wi-Fi 7 测速 |

> 当前 v0.5.0 **默认不预装**任何 Tier-2 插件：按 `/Plugin` 剩余空间（扣除 `zteplus.xz ≈ 3.24 MiB` 与所选代理核心后仍须保留 `≥ 2.5 MiB` JFFS2 GC 底线）按需加装即可。
> 所有 `manifest.json` / `ui-schema.json` 都由 `tools/test_cpk_pack.py` 在 CI 中逐项校验，
> 保证描述文件与设备 schema 永不漂移。
