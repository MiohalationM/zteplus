# `net-socat-relay` — IPv6 → IPv4 端口转发

家庭宽带通常只有 **公网 IPv6**，而很多老设备（旧 NAS、监控 NVR、打印机、只有 IPv4 的服务）
无法直接暴露在 IPv6 上。本插件在路由器上做一个极轻量的 **IPv6 监听 → IPv4 转发**，
把 `[家庭 IPv6]:8443` 直接映射到 `192.168.5.20:443`。

| 项 | 值 |
|---|---|
| 插件 ID | `net-socat-relay` |
| 底层组件 | [`socat`](http://www.dest-unreach.org/socat/)（GPL-2.0）或 [`realm`](https://github.com/zhboner/realm)（MIT） |
| 许可证 | GPL-2.0 / MIT |
| 预估 `/Plugin`（`xz`） | **~0.5 MiB** |
| 常驻内存 | `memory_mb: 4` |
| 端口 | 用户配置（默认 `tcp/8443`） |
| 自启 | 是 |

---

## 1. 典型用法

```
公网 IPv6 客户端
   │  https://[2408:xxxx::1]:8443
   ▼
BE5100 (zteplus :9099)
   │  net-socat-relay
   ▼
NAS 192.168.5.20:443   （仅 IPv4）
```

* 适合 **NAS Web 管理、监控 NVR、Home Assistant、打印机**；
* 不修改原厂 IPv6 防火墙策略，只在 `ZTEPLUS_*` 自有链内放行；
* 支持 `source_allow` CIDR 白名单，避免端口对全网裸奔。

---

## 2. 配置项

| key | 类型 | 说明 |
|---|---|---|
| `listen_port` | number (1024–65535) | 公网 IPv6 上开放的端口 |
| `target_host` | text (IPv4) | 内网目标地址 |
| `target_port` | number (1–65535) | 内网目标端口 |
| `proto` | select | `tcp` / `udp` |
| `source_allow` | text | 可选 CIDR 白名单，留空表示任意来源 |
| `enabled` | boolean | 一键启停 |

> 端口必须避开保留服务：`:9099`、`:9090/:7890/:7892/:1053/:1054`、`dnsmasq :53`、
> `uuplugin 14554/16363`、`custom_webd 8085/8086`。

---

## 3. 构建

```bash
# socat 静态交叉编译（musl）
wget http://www.dest-unreach.org/socat/download/socat-1.8.0.3.tar.gz
tar xf socat-1.8.0.3.tar.gz && cd socat-1.8.0.3
CC=aarch64-linux-musl-gcc ./configure --disable-openssl --disable-readline
make -j4
aarch64-linux-musl-strip socat

python tools/cpk_pack.py pack \
  --manifest plugins/net-socat-relay/manifest.json \
  --ui-schema plugins/net-socat-relay/ui-schema.json \
  --binary ./socat \
  --out dist/net-socat-relay-0.9.4.cpk \
  --sign-key keys/cpk_ed25519
```

---

## 4. 安全建议

1. **一定**配置 `source_allow`（例如只允许自己的办公网段或 `2408::/16`）；
2. 只转发 **HTTPS/管理端口**，不要把 SMB/RDP 直接暴露；
3. 优先配合 `http-gateway` 用 HTTPS 域名访问，避免明文管理界面；
4. 不需要时立即在「插件中心」停用——插件停止即关闭监听，规则随进程退出清理。

---

## 5. 与 `ipv6-guard` 的关系

`ipv6-guard` 是 Tier-0 内建模块（0 闪存），负责 **动态 IPv6 前缀变化后的后缀放行**；
本插件负责 **具体的端口转发**。两者独立：
即使不装本插件，`ipv6-guard` 也能保证重拨换前缀后家里 IPv6 服务不掉线。
