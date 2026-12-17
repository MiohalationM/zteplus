# `http-gateway` — HTTPS 反向代理 + ACME

给家里的 NAS / Home Assistant / 相册服务配一个 **独立 HTTPS 域名**，证书自动申请与续期。
这是闭源 Lucky 的开源轻量替代：单静态二进制、无 SQLite、无常驻 Node 进程。

| 项 | 值 |
|---|---|
| 插件 ID | `http-gateway` |
| 底层组件 | 自研 Go 反代 + [`lego`](https://github.com/go-acme/lego)（MIT）ACME 客户端 |
| 许可证 | MIT |
| 预估 `/Plugin`（`xz`） | **~2.3 MiB** |
| 常驻内存 | `memory_mb: 18` |
| 端口 | `tcp/9443`（HTTPS）、`tcp/9080`（HTTP-01 挑战） |
| 自启 | 是 |

---

## 1. 典型用法

```
https://home.example.com:9443  ──▶  NAS 192.168.5.20:443
https://ha.example.com:9443    ──▶  Home Assistant 192.168.5.21:8123
```

* 域名用 **AAAA** 记录解析到家庭公网 IPv6；
* ACME 通过 **TLS-ALPN-01** 或 **HTTP-01** 自动签发 Let's Encrypt 证书；
* 证书与私钥存 `/var/run/zteplus/plugins/http-gateway/acme/`（tmpfs，重启重签/缓存恢复）；
* 支持 HSTS、可选 Basic Auth、可选忽略后端自签名证书。

> **诚实边界**：如果家庭宽带 **没有公网 IPv6**，ACME 无法完成验证，
> 请改用 DNS-01（需要 DNS API Token）或改走 `vpn-wireguard` 隧道访问。

---

## 2. 配置项

### 站点（`site`）

| key | 类型 | 说明 |
|---|---|---|
| `domain` | text (pattern) | 已解析到家庭公网 IPv6 的域名 |
| `upstream` | text (pattern) | 后端 `http://` 或 `https://` 地址 |
| `listen_port` | number | HTTPS 监听端口，默认 9443 |
| `upstream_insecure` | boolean | 忽略后端自签名证书 |

### 证书（`tls`）

| key | 类型 | 说明 |
|---|---|---|
| `acme_email` | text (email) | Let's Encrypt 通知邮箱 |
| `acme_enabled` | boolean | 是否自动签发/续期 |
| `hsts` | boolean | 是否下发 `Strict-Transport-Security` |
| `basic_auth_user` | text (≤32) | 可选基本认证用户名 |
| `basic_auth_password` | password (secret) | 可选基本认证口令，回写时保留原值 |

---

## 3. 构建

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -trimpath -ldflags="-s -w" -o http-gateway ./cmd/gateway

python tools/cpk_pack.py pack \
  --manifest plugins/http-gateway/manifest.json \
  --ui-schema plugins/http-gateway/ui-schema.json \
  --binary ./http-gateway \
  --out dist/http-gateway-1.1.0.cpk \
  --sign-key keys/cpk_ed25519
```

---

## 4. 端口与冲突

* `tcp/9443` 与 `tcp/9080` 均非保留端口，但**同一时间只能有一个插件占用**；
* 不要使用 `:443`/`:80`（原厂 Web 已占用）或 `:9099`（控制台）、`:9090`（核心 API）；
* 若同时安装 `net-socat-relay`，请避免两者监听同一端口。

---

## 5. 为什么不用 Lucky / Nginx Proxy Manager

| 方案 | 问题 |
|---|---|
| Lucky | 闭源、体积大、面板依赖多 |
| Nginx Proxy Manager | 需要 Docker + SQLite，BE5100 无 USB、无 SECCOMP |
| Caddy | 体积与内存可接受，但证书管理不可视化 |
| **本插件** | 单静态 Go、~2.3 MiB `xz`、配置表单自动渲染、证书自动续期、零 SQLite |
