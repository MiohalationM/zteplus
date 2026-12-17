# `vpn-wireguard` — WireGuard 远程回家（首推）

把家里的 **公网 IPv6** 变成一条手机/笔记本可直接拨入的加密隧道，无中转、无限速。
BE5100 的 Cortex-A53 **没有 ARMv8 AES 加密扩展**，WireGuard 的 ChaCha20-Poly1305
正是为此类 CPU 优化的算法，实测开销远低于 TLS 类方案。

| 项 | 值 |
|---|---|
| 插件 ID | `vpn-wireguard` |
| 底层组件 | [`boringtun`](https://github.com/cloudflare/boringtun)（BSD-3-Clause）或 [`wireguard-go`](https://git.zx2c4.com/wireguard-go)（MIT） |
| 许可证 | BSD-3-Clause / MIT |
| 预估 `/Plugin`（`xz`） | **~1.8 MiB** |
| 常驻内存 | `memory_mb: 12` |
| 端口 | `udp/51820`（可改） |
| 自启 | 是（`autostart: true`） |

---

## 1. 典型拓扑

```
手机(5G)  ──公网 IPv6──▶  家庭宽带 IPv6 前缀
                            │
                            ▼
                  BE5100 (zteplus :9099)
                            │  vpn-wireguard 插件
                            ▼
                    ULA fd00::/64
                            │
              ┌─────────────┴─────────────┐
              ▼                           ▼
        NAS 192.168.5.20            Home Assistant
```

* 手机拿到 `fd00::/64` 内的地址，可直接访问 NAS 全部服务；
* 路由器的原厂 IPv6 直连与 Wi-Fi 7 **完全不受影响**；
* 不需要公网 IPv4、不需要端口映射、不需要 VPS 中转。

---

## 2. 配置项（`ui-schema.json`）

| key | 类型 | 说明 |
|---|---|---|
| `listen_port` | number (1024–65535) | 公网 IPv6 上开放的 UDP 端口 |
| `private_key` | password (secret) | 路由器侧私钥，仅本地保存 |
| `address` | text (pattern) | 隧道接口地址，建议 `fd00::1/64` |
| `mtu` | number (1280–1500) | 默认 1420，PPPoE 环境足够 |
| `peer_name` | text (≤32) | 手机/笔记本的显示名 |
| `peer_public_key` | text (base64) | 对端客户端公钥 |
| `peer_allowed_ips` | text | 允许走隧道的网段 |
| `keepalive` | select | `0` / `25` / `60` 秒 |

> `private_key` 被标记为 `password` + `secret`，后端 **GET 不返回明文**，
> PUT 时若该字段为空则保留原值（`plugins.PreserveSecrets`）。

---

## 3. 构建

```bash
# 方案 A：boringtun（Rust，体积更小）
git clone https://github.com/cloudflare/boringtun && cd boringtun
cargo build --release --target aarch64-unknown-linux-musl
strip target/aarch64-unknown-linux-musl/release/boringtun

# 方案 B：wireguard-go（纯 Go，交叉编译最简单）
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags="-s -w" -o wireguard-go .

# 打包（会自动填 binary_sha256 并做静态 ELF 校验）
python tools/cpk_pack.py pack \
  --manifest plugins/vpn-wireguard/manifest.json \
  --ui-schema plugins/vpn-wireguard/ui-schema.json \
  --binary ./wireguard-go \
  --out dist/vpn-wireguard-1.0.2.cpk \
  --sign-key keys/cpk_ed25519
```

---

## 4. 安装

```bash
# 设备侧信任发布公钥后，通过 Web 控制台「插件中心」上传 .cpk
# 或使用 PC 侧安装器：
python tools/zteplus_setup.py install --trusted-cpk-key keys/cpk_ed25519.b64
```

安装后：

1. 在「插件中心」点击 `vpn-wireguard` → 配置表单自动渲染；
2. 填入 `private_key`（`wg genkey` 生成）与手机端 `peer_public_key`；
3. 点击启用，插件在 tmpfs 中运行，重启后由 `autostart` 自动拉起；
4. 手机端 WireGuard 客户端 `Endpoint` 填 `<家庭 IPv6 地址>:51820`。

---

## 5. 安全边界

* **仅 UDP/51820**，无明文服务；私钥不落日志、不回传前端；
* 运行态全部在 `/var/run/zteplus/`（tmpfs），**不写闪存**；
* 卸载时按 `files` 清单逐项删除，配置一并清除，零残留；
* 如果家庭宽带 **没有公网 IPv6**，请改用 `vpn-easytier-mini` / `tunnel-frpc`
  （见 `docs/PLUGIN-DESIGN.md` §5 预留清单）。
