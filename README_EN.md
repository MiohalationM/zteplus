<div align="center">

<img src="web/src/mark.svg" width="80" height="80" alt="ZTEPlus Logo" />

# ZTEPlus

**Zero-flash enhancement for stock ZTE routers.**

An open-source SSH toolbox, zero-flash router dashboard, hot-reloadable plugin market, and native AI (MCP) integration for stock ZTE routers — **installable entirely from an Android phone**, keeping stock Wi-Fi 7 & hardware offload intact and fully reversible.

<sub>Phone-Only Setup · Standalone SSH Toolbox · Hot-Reload Plugins · Native AI (MCP)</sub>

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml"><img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/MiohalationM/zteplus/releases"><img src="https://img.shields.io/github/v/release/MiohalationM/zteplus?label=release&color=0c8f6c" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Core-GPL--3.0-2563eb" alt="Core GPL-3.0" /></a>
  <a href="#official-plugin-ecosystem"><img src="https://img.shields.io/badge/Plugins-MIT-10b981" alt="Official Plugins MIT" /></a>
  <img src="https://img.shields.io/badge/Go-Zero_Deps-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
</p>

<p>
  <a href="README.md">简体中文</a> · <b>English</b> · <a href="https://zteplus.org">Website & Docs</a> · <a href="https://zteplus.org/demo/">Live Demo</a>
</p>

<p>
  <a href="#why-zteplus">Highlights</a> ·
  <a href="#ai--mcp">AI &amp; MCP</a> ·
  <a href="#official-plugin-ecosystem">Plugins</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#supported-models">Supported Models</a> ·
  <a href="#restore--maintenance">Restore</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web Console Overview" width="100%" />
</picture>

</div>

> **Language note**: The router web console, `ZTEPlus-Tool` UI, and detailed technical docs are currently in Simplified Chinese (`zh-CN`). English UI localization and international `ZXHN` router adaptations are warmly welcomed via [Discussions](https://github.com/MiohalationM/zteplus/discussions) and Pull Requests!

---

## Why ZTEPlus

- **📱 Phone-Only Setup**: No PC or Ethernet cable needed. Connect an Android phone to router Wi-Fi to cold-backup `config.bin`, unlock persistent SSH, and install the dashboard — the web console is also natively mobile-friendly.
- **🧰 Standalone Cross-Platform Toolbox**: `ZTEPlus-Tool` works completely independently from the dashboard. Even without installing ZTEPlus, you can use it on phone or desktop to backup/verify `config.bin`, toggle Telnet, persist key-based SSH, disable silent firmware updates, and restore stock.
- **🤖 Native AI (MCP & Skills)**: Manage the dashboard, diagnose issues, and tune stock Wi-Fi or hardware offload directly with AI; installed plugins plug into router MCP automatically, and bundled AI Skills help build new plugins or adapt new ZTE models.
- **⚡ Zero-Flash, Multi-Core Scheduling & Full Hardware Offload**: Never touches read-only stock firmware partitions. Stock Wi-Fi 7 drivers, FFE/NPU hardware offload, stock admin panel, and official app remain intact. Automatically lifts the stock launcher's CPU0-only affinity pin so the console, DNS engine, and plugins use all online cores (avoiding contention with CPU0 network IRQs). Caches and logs live strictly in RAM (`tmpfs`), with automatic direct fallback on faults.
- **🧩 Hot-Reload Plugins, Official Common Runtime & USB Storage**: Install, configure, upload custom icons, start/stop, and uninstall `.rpkg` plugins without rebooting. Install the official common runtime `zteplus-box` once and add lightweight official plugins at just **`9–30 KiB`** each (~82% less flash, ~60% less PSS RAM), with read-only-discovered USB external storage (Beta, up to `128 MiB`/pkg). A new **Remote Access** sidebar entry groups tunnel and VPN plugins, chained installs fetch the common runtime automatically, and inline cleanup reclaims old backups when flash runs low.
- **🛡️ Ready-to-Use Home Network Suite**: Built-in encrypted DNS (DoT/DoH), local privacy/ad/tracker domain filtering, per-device QoS & game-console direct bypass, Wake-on-LAN, IPv6 suffix firewalling, and Home Assistant integration.

---

## AI & MCP

ZTEPlus ships a built-in LAN **MCP (Model Context Protocol)** server compatible with mainstream AI coding/chat clients, paired with practical AI guides in [`skills/`](skills/) for both daily management and extending the project:

- **Dashboard Control & Diagnostics**: Query live throughput, connected clients, DNS latency, and filter hits or apply per-device policies in natural language. Read-only by default, with granular permission gates, pre-write snapshots, and one-click rollback.
- **Stock Router Low-Level Tuning**: After verifying a matching-firmware cold backup in `ZTEPlus-Tool` and passing explicit confirmation, AI can diagnose and tune stock Wi-Fi channels/txpower, hardware acceleration (FFE/NPU), DHCP leases, and port forwarding — with automatic rollback if unconfirmed.
- **Plugin MCP Integration & AI-Assisted Porting**: Plugins declaring `expose_status: true` automatically expose sanitized read-only status/log summaries to the router's MCP server on install (never touching config or secrets). Pair with [`skills/zteplus-plugin-adapt/SKILL.md`](skills/zteplus-plugin-adapt/SKILL.md) to wrap existing static binaries or services into `.rpkg` packages.
- **AI-Assisted New Router Adaptation**: Built on a 3-layer multi-device architecture (MTK + Qualcomm). Share sanitized hardware probe output and follow [`skills/zteplus-device-adapt/SKILL.md`](skills/zteplus-device-adapt/SKILL.md) + [`AGENTS.md`](AGENTS.md) so AI agents can help draft isolated `DeviceProfile` PRs — including international carrier/retail `ZXHN` models.

---

## Official Plugin Ecosystem

All 8 official plugins and the official common runtime are open-sourced in standalone repositories under the **MIT License** (easy to audit, fork, or learn from). Install with one click from **Plugins → Explore Market** or the **Remote Access** tab in the console, or sideload local `.rpkg` packages with custom icons:

| Plugin | Description | Lightweight Size | Hardware Verified |
| :--- | :--- | :---: | :--- |
| [**Official Common Runtime `zteplus-box`**](https://github.com/MiohalationM/zteplus-plugin-box) | 8-in-1 official common runtime; install once and share across all 8 official plugins (~82% less flash, ~60% less PSS RAM) | `~2.89 MiB`<br /><sub>install once · shared</sub> | ✅ BE5100 |
| [**`lan-speed`**](https://github.com/MiohalationM/zteplus-plugin-lan-speed) | Browser-based LAN Wi-Fi throughput, latency/jitter benchmark & room comparison | **`~15 KiB`** | ✅ BE5100 |
| [**`ddns`**](https://github.com/MiohalationM/zteplus-plugin-ddns) | Multi-provider DDNS with IPv6 dynamic prefix composition & instant reconnect sync | **`~15 KiB`** | ✅ BE5100 |
| [**`wireguard`**](https://github.com/MiohalationM/zteplus-plugin-wireguard) | Userspace WireGuard home-VPN server with phone QR codes, keeping FFE intact | **`~30 KiB`** | ✅ BE5100 |
| [**`tailscale`**](https://github.com/MiohalationM/zteplus-plugin-tailscale) | Zero-public-IP mesh VPN & subnet router with slim core dispatch | **`~3.65 MiB`**<br /><sub>slim core included</sub> | ✅ Slim BE5100<br />🧪 Full pending |
| [**`home-dns`**](https://github.com/MiohalationM/zteplus-plugin-home-dns) | Custom LAN hostnames for NAS/homelab, wildcard split-DNS & family protection | **`~15 KiB`** | ✅ BE5100 |
| [**`net-capture`**](https://github.com/MiohalationM/zteplus-plugin-net-capture) | Pure-Go `AF_PACKET` + BPF whole-LAN capture, per-device domain insights & PCAP export | **`~9 KiB`** | ✅ BE5100 running |
| [**`smart-qos`**](https://github.com/MiohalationM/zteplus-plugin-smart-qos) | Pure-Go HTB + kernel `fq_codel` upload SQM, game/ACK priority & per-device rate limits | **`~12 KiB`** | 🧪 Offline verified |
| [**`ssh-tunnel`**](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) | Agentless SSH reverse tunnel gateway with 3-step setup wizard, single-port wildcard ingress, optional TOTP 2FA & timed auto-close | **`~20 KiB`** | ✅ BE5100 |

> <sub>Note: Sizes above show the lightweight incremental download when paired with the official common runtime (`tailscale` includes its slim core). Full standalone packages remain available on each plugin's GitHub Releases as an optional fallback.</sub>

**Low-barrier plugin development (RPKG v1.2 · AI-assisted workflows warmly welcomed):**

- **No firmware SDK & zero-router local dev**: A plugin is just `manifest.json` + a static binary (or even plain HTML / shell). Auth, reverse proxy, theme sync, dynamic ports, host capability bridge (`RPKG_HOST_API`), and AI MCP exposure are handled by the host; use `rpkg init` and `rpkg dev` to scaffold and preview plugins locally without a router.
- **Official common runtime & USB storage (`v2.1+`)**: Pair lightweight official plugins (`9–30 KiB` for pure-Go plugins, `~3.65 MiB` for `tailscale` slim core) with [`zteplus-box`](https://github.com/MiohalationM/zteplus-plugin-box) (`~2.89 MiB`, installed once and shared by all 8 official plugins) while keeping per-plugin process/cgroup isolation; build `zteplus-compact` for tiny-flash routers, or bind USB external storage (Beta, up to `128 MiB`/pkg, never touching stock Samba/FTP mounts). See [`RPKG-V1.md`](docs/design/RPKG-V1.md) and [`MULTICALL-PLUGIN-BOX-POC.md`](docs/design/MULTICALL-PLUGIN-BOX-POC.md).
- **Ready for AI coding agents**: Feed [`skills/zteplus-plugin-adapt/SKILL.md`](skills/zteplus-plugin-adapt/SKILL.md), the starter templates ([`ui-starter`](plugins/ui-starter/README.md) / [`home-note`](plugins/home-note/README.md)), and any MIT official plugin above to your AI agent to wrap existing open-source tools and run offline verification automatically.
- **Self-hosted distribution**: Publish `.rpkg` releases in your own GitHub repo and users can install/update straight from the Plugin Market — no central approval needed. Share what you build in [Discussions](https://github.com/MiohalationM/zteplus/discussions)!

---

## Screenshots

### Mobile Experience (Install + Daily Management Without a PC)

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png"><img src="docs/assets/mobile-overview.png" alt="Mobile Network Overview" width="100%" /></a>
      <br /><b>Overview</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png"><img src="docs/assets/mobile-devices.png" alt="Mobile Device Control" width="100%" /></a>
      <br /><b>Devices</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png"><img src="docs/assets/mobile-dns.png" alt="Mobile Encrypted DNS and Filtering" width="100%" /></a>
      <br /><b>Encrypted DNS &amp; Filter</b>
    </td>
  </tr>
</table>

### Standalone Cross-Platform Toolbox (Backup / SSH Without Installing the Console)

<table>
  <tr>
    <td width="75%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png"><img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus-Tool Desktop" width="100%" /></a>
      <br /><b>Desktop</b>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png"><img src="docs/assets/toolbox-mobile.png" alt="ZTEPlus-Tool Android" width="100%" /></a>
      <br /><b>Android</b>
    </td>
  </tr>
</table>

### Plugin Ecosystem & AI (MCP) Center

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugins-light.png"><img src="docs/assets/plugins-light.png" alt="Plugin Center" width="100%" /></a>
      <br /><b>Plugin Center</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugin-market-light.png"><img src="docs/assets/plugin-market-light.png" alt="Plugin Market" width="100%" /></a>
      <br /><b>Explore Market</b>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png"><img src="docs/assets/ai-mcp-light.png" alt="AI and MCP Center" width="100%" /></a>
      <br /><b>AI &amp; MCP Center</b>
    </td>
  </tr>
</table>

---

## Quick Start

Takes **3–5 minutes** while keeping your existing WAN/PPPoE and Wi-Fi settings. You only need your router's stock admin password:

1. **Download `ZTEPlus-Tool`**: Grab the Android APK, unsigned iOS IPA (iOS 16+, self-signing required), or desktop build (Windows / macOS / Linux) from [GitHub Releases](https://github.com/MiohalationM/zteplus/releases) (or [`zteplus.org`](https://zteplus.org)).
2. **Connect to Router Wi-Fi**: Launch `ZTEPlus-Tool`, enter the router IP (default `192.168.5.1`) and stock admin password. It automatically identifies the hardware profile and exports a round-trip verified cold backup of `config.bin`.
3. **Choose your mode**:
   - **One-Click Full Suite**: Cold backup → persist key-based Dropbear SSH & close plaintext Telnet → disable silent stock OTA → launch web console at **`http://192.168.5.1:9099`**.
   - **SSH-Only Mode**: Skip the web console and only use the toolbox for `config.bin` backup, persistent SSH, and OTA guard.

---

## Supported Models

See [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) and [`docs/devices/README.md`](docs/devices/README.md) for detailed hardware profiles and `/Plugin` flash headroom:

| Model | Board ID | Min Firmware | Toolbox (Backup / SSH) | Web Console |
| :--- | :--- | :--- | :---: | :---: |
| **[ZTE BE7200 Max](docs/devices/SR7420.md)** | `SR7420` | `V1.0.0.2B4.8000` | Backup and SSH tested | Full install and restart tested, uninstall pending |
| **ZTE BE7200 Pro+** | `SR7410` | `V1.0.0.7B4.8000+` | ✅ Verified | ✅ Full |
| **ZTE BE6800 Pro+** | `SR7310` | `V1.0.0.4B8.8000+` | ✅ Verified | ✅ Full |
| **[ZTE Xingyun MAX (Wired 5×2.5G)](docs/devices/SR1010.md)** | `SR1010` | `V1.0.0.2B7.8000+` | ✅ Verified | ✅ Full |
| **ZTE BE5100 Pro+** | `SR7110` | `V1.0.0.4B8.8000+` | ✅ Verified | ✅ Full |
| **ZTE BE5100** | `SR7100` | `V1.0.0.4B8.8000+` | ✅ Verified | ✅ Full |
| **ZTE BE3600 Pro** | `SR7011` | `V1.0.0.2B4.8000+` | ✅ Verified | ✅ Compact |
| **[ZTE AX3000 Pro+](docs/devices/SR6110.md)** | `SR6110` | `V1.0.0.5B7.8000+` | ✅ Verified | 🧪 Lite ARM64 (Beta) |
| **[ZTE AX5400 Pro+](docs/devices/SR6211.md)** | `SR6211` | `V1.0.0.7B6.8000+` | ✅ Verified | 🧪 Lite ARM64 (Beta) |
| **ZTE AX3000** | `E2631` | `V1.0.0.7B6.8000+` | ✅ Verified | 🧪 Lite (Beta) |
| **[ZTE AX1500 Youth](docs/devices/SR6001T.md)** | `SR6001T` | `V1.0.0.4B3.8000+` | ✅ Backup & Telnet (No SSH) | ❌ Toolbox Only |
| **[ZTE AX3000T](docs/devices/E2631T.md)** | `E2631T` | `V1.0.0.8B6.8000+` | ✅ Backup & Telnet (No SSH) | ❌ Toolbox Only |
| **Other ZTE / ZXHN Models** | Retail & Carrier `ZXHN` | — | 🤝 PRs Welcome | 🤝 AI-Assisted |

> <sub>**ZTE BE3600 Pro (`SR7011`) note**: Uses stock `uuplugind` autostart (routed mode only; not supported in AP/bridge mode). If stock NetEase UU Accelerator is installed on `/Plugin/uuplugin`, `ZTEPlus-Tool` protects it read-only by default and provides an opt-in **Beta safe backup + chain-load coexistence** toggle (original stock UU files are automatically restored on full restore). See [`docs/devices/SR7011.md`](docs/devices/SR7011.md).</sub>
>
> <sub>Own another ZTE / `ZXHN` router (domestic or international ISP model)? Open a [Device Adaptation Request](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml) or follow [`AGENTS.md`](AGENTS.md) & [`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md) to submit a sanitized adaptation PR.</sub>

<details>
<summary><b>Runtime Optimization &amp; Real-Hardware Benchmarks (Multi-Core / DNS QPS / 256 MiB Footprint)</b></summary>

<br />

ZTE's stock plugin launcher pins child processes to CPU0 — the same core handling Wi-Fi/NIC interrupts. Both full ZTEPlus and Lite automatically clear the inherited CPU0 affinity mask at startup so the console, DNS engine, and `.rpkg` plugins schedule across all online cores — **with zero overclocking and zero changes to stock IRQs or FFE/NPU offload**:

- **Lifting the CPU0 launcher pin**: On `SR7310` (BE6800 Pro+), local 4-stream wired TCP slow-path throughput measured **`541.8 Mbps`** pinned to CPU0 vs. **`728.4 Mbps`** on idle CPU1. On `E2631` (AX3000 Lite) loaded with 35k filter rules, DNS throughput moved from **`1,893.6 QPS`** (single-core phase) to **`3,923.0 QPS`** (dual-core scheduling phase).
- **Zero-pointer DNS & filter engine**: On `SR7110` (BE5100 Pro+) at 32-way wired concurrency, local filter hits reached **`7,369.3 QPS`** and upstream resolution **`3,256.8 QPS`**.
- **256 MiB compact-tier headroom**: On `SR7011` (BE3600 Pro, compact profile), 8-way DNS measured **`1,154.7 QPS`** (P99 **`11.15 ms`**) while leaving **`60.5–72.5 MiB`** RAM available.

<sub>Figures reflect historical hardware baseline runs (measuring router-local DNS/slow-path compute rather than stock FFE hardware-offloaded WAN throughput). Full methodology and re-test criteria live in [`docs/design/DEVICE-VALIDATION.md`](docs/design/DEVICE-VALIDATION.md).</sub>

</details>

---

## Restore & Maintenance

- **Forgot console password**: Click **Reset Console Password** inside `ZTEPlus-Tool`.
- **Upgrade ZTEPlus & Config Recipes**: Run a **one-click online update** inside **System & Maintenance** (via official acceleration `dl.zteplus.org`, with live progress, cancel support, and a built-in changelog viewer), drag-and-drop a signed local `.xz` package, or perform an in-place config-preserving upgrade via `ZTEPlus-Tool`. `.zteplus` backups also include secret-free plugin configuration recipes so you can restore plugin configs on demand after migrating or resetting (zero auto-download).
- **Upgrade stock ZTE firmware**: Run **Standard Uninstall (Keep SSH)** first → upgrade in stock admin UI → save a fresh `config.bin` backup → reinstall ZTEPlus.
- **Multiple ZTE routers & EasyMesh**: For standard EasyMesh setups, **installing on the primary router alone covers the whole home**. Power users can also run ZTEPlus on a secondary router as an extra ARM64 plugin host by installing before Mesh pairing and turning off AdBlock + custom DNS upstreams on the secondary node (auto-switches to stock DNS passthrough with zero conflict; note `BE3600 Pro` stock `uuplugind` skips autostart in AP/bridge/Slave mode).
- **Two-tier rollback**: Choose **Standard Uninstall** (keeps SSH, instant return to stock forwarding) or **Full Factory Restore** (removes SSH while preserving WAN & Wi-Fi settings).

<details>
<summary><b>Developer Quickstart: Local Mock Preview (<code>--dev-mock</code>) &amp; Offline CI Checks</b></summary>

<br />

Preview the entire web console locally without a router (default password `zteplus-dev-mock`):

```bash
(cd web && npm ci && npm run build)
(cd src/zteplus && go run -tags devmock . --dev-mock --listen 127.0.0.1:9099)
# Open http://127.0.0.1:9099
```

100% offline test suite (mirrors GitHub Actions CI):

```bash
(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd web && npm test && npm run build)
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

Core architecture invariants enforced by CI:
- `src/zteplus/go.mod` has **strictly zero third-party `require` dependencies** (Go stdlib only).
- Web bundle stays **≤ 250 KiB total gzip** and **≤ 100 KiB per JS chunk** with zero external fonts/CDNs.
- Every write to router `/Plugin` enforces a strict **≥ 2.5 MiB free-space floor**.

</details>

---

## License, Credits & Disclaimer

- **License**: Core repository is licensed under **GNU GPL v3.0** ([`LICENSE`](LICENSE)); all 8 standalone official plugin repositories and the official common runtime `zteplus-plugin-box` are licensed under the **MIT License**.
- **Community**: Open-source sharing and feedback on [`GitHub Discussions`](https://github.com/MiohalationM/zteplus/discussions), [`LINUX DO`](https://linux.do), and [QQ Group `1020223454`](https://qm.qq.com/q/lRM06u19rW) (Chinese user community).
- **Credits**: Built with [`Dropbear`](https://github.com/mkj/dropbear), [`musl libc`](https://musl.libc.org/), [`Preact`](https://github.com/preactjs/preact), [`Vite`](https://github.com/vitejs/vite), [`mkst/zte-config-utility`](https://github.com/mkst/zte-config-utility), and the open-source ZTE router community (full notices in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
- **Disclaimer**: Independent community project — not affiliated with or endorsed by ZTE Corporation. Intended strictly for user-owned devices on your own LAN using your stock administrator password. Contains no unauthenticated exploits, stock firmware images, or closed-source forwarding cores. Always create and verify a `config.bin` cold backup before modifying your router.
