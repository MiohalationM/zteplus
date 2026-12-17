# `net-iperf3-diag` — iperf3 网络诊断

在路由器上跑一个 **iperf3 服务端**，用来验证从手机/电脑/NAS 到路由器的真实吞吐、
丢包与抖动。适合验收 Wi-Fi 7、千兆有线、以及排查"NAS 只有 30 MB/s"这类问题。

| 项 | 值 |
|---|---|
| 插件 ID | `net-iperf3-diag` |
| 底层组件 | [`iperf3`](https://github.com/esnet/iperf)（BSD-3-Clause） |
| 许可证 | BSD-3-Clause |
| 预估 `/Plugin`（`xz`） | **~0.55 MiB** |
| 常驻内存 | `memory_mb: 6` |
| 端口 | `tcp/5201`（可改） |
| 自启 | **否**（诊断工具，按需手动启动） |

---

## 1. 典型用法

```bash
# 在手机/电脑/NAS 上：
iperf3 -c 192.168.5.1 -p 5201 -t 10 -P 4      # 上行（客户端 → 路由器）
iperf3 -c 192.168.5.1 -p 5201 -t 10 -P 4 -R   # 下行（路由器 → 客户端）

# UDP 抖动/丢包：
iperf3 -c 192.168.5.1 -p 5201 -u -b 900M -t 10
```

在「插件中心」启动插件后，服务端只在 LAN 地址监听（`bind_address` 留空 = 仅 LAN）。
`auto_stop: true` 会在一次测速结束后自动停止服务，避免长期占用端口与内存。

---

## 2. 配置项

| key | 类型 | 说明 |
|---|---|---|
| `listen_port` | number (1024–65535) | iperf3 服务端端口 |
| `protocol` | select | `tcp` / `udp` |
| `duration` | number (1–60) | 单次默认时长 |
| `parallel` | number (1–16) | 并行流数，Wi-Fi 7 建议 4–8 |
| `bind_address` | text (IPv4/空) | 留空表示仅 LAN |
| `auto_stop` | boolean | 测速后自动停止 |

---

## 3. 构建

```bash
wget https://downloads.es.net/pub/iperf/iperf-3.17.1.tar.gz
tar xf iperf-3.17.1.tar.gz && cd iperf-3.17.1
CC=aarch64-linux-musl-gcc ./configure --disable-shared --enable-static
make -j4
aarch64-linux-musl-strip src/iperf3

python tools/cpk_pack.py pack \
  --manifest plugins/net-iperf3-diag/manifest.json \
  --ui-schema plugins/net-iperf3-diag/ui-schema.json \
  --binary src/iperf3 \
  --out dist/net-iperf3-diag-3.17.1.cpk \
  --sign-key keys/cpk_ed25519
```

---

## 4. 验收参考值（BE5100 真机实测口径）

| 链路 | 预期 |
|---|---|
| 千兆有线（NAS → 路由器） | ≥ 940 Mbps |
| Wi-Fi 7 近距离（2.5G 口） | 1.4–1.9 Gbps（多流） |
| `hybrid` 代理 TCP REDIRECT | 209–248 Mbps（取决于加密算法与 CPU） |

> 注意：如果测速期间 `hybrid` 模式正在接管该设备，TCP 流量会经过代理核心，
> 数值会显著低于原厂 FFE 直连。测速前请把该设备设为 **角色 3（纯净直连）**。

---

## 5. 为什么值得单独做一个插件

* 路由器自带测速多数只测 **WAN 到外网**，无法测 **LAN 内真实带宽**；
* NAS 用户最常遇到"内网只有 30 MB/s"的问题，需要分段定位（网线/交换机/Wi-Fi/路由）；
* iperf3 只有 ~0.55 MiB，是最便宜的排障工具；
* 作为 **非自启** 插件，用完即停，不占常驻内存。
