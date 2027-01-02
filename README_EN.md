<div align="center">

<img src="web/src/mark.svg" width="80" height="80" alt="ZTEPlus Logo" />

# ZTEPlus

**Zero-flash enhancement for stock ZTE routers.**

A **standalone cross-platform SSH toolbox** and a **zero-flash web dashboard** for stock ZTE routers — use either or both: unlock persistent key-based SSH with round-trip verified backups without installing any panel, or deploy the full dashboard **straight from your phone** with hot-reloadable plugins, encrypted DNS, and native AI (MCP) control while keeping stock Wi-Fi 7 and hardware offload intact.

<sub>Standalone SSH Toolbox · Phone-Only Setup · Zero Telemetry &amp; Offline Ready · Hot-Reload Plugins · Native AI</sub>

<p>
  <a href="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml"><img src="https://github.com/MiohalationM/zteplus/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/MiohalationM/zteplus/releases"><img src="https://img.shields.io/github/v/release/MiohalationM/zteplus?label=release&color=0c8f6c" alt="Latest Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Core-GPL--3.0-2563eb" alt="Core GPL-3.0" /></a>
  <a href="#plugin-ecosystem"><img src="https://img.shields.io/badge/Plugins-MIT-10b981" alt="Official Plugins MIT" /></a>
  <img src="https://img.shields.io/badge/Go-Zero_Deps-00ADD8?logo=go&logoColor=white" alt="Go Pure Stdlib" />
  <a href="docs/SPONSORS.md"><img src="https://img.shields.io/badge/Credits_%26_Sponsors-Support-946ce6" alt="Credits and Sponsors" /></a>
</p>

<p>
  <a href="README.md">简体中文</a> · <b>English</b> · <a href="https://zteplus.org">Website &amp; Docs</a> · <a href="https://zteplus.org/demo/">Live Demo</a> · <a href="docs/SPONSORS.md">Credits &amp; Sponsors</a>
</p>

<p>
  <a href="#highlights">Highlights</a> ·
  <a href="#ai--mcp">AI &amp; MCP</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#plugin-ecosystem">Plugins</a> ·
  <a href="#supported-models">Models</a> ·
  <a href="#restore--maintenance">Restore</a> ·
  <a href="#credits--support">Credits</a>
</p>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/overview-dark.png" />
  <img src="docs/assets/overview-light.png" alt="ZTEPlus Web Console Overview" width="100%" />
</picture>

</div>

> **Language note**: The router web console, `ZTEPlus-Tool` UI, and detailed technical docs are currently in Simplified Chinese (`zh-CN`). English UI localization and international `ZXHN` router adaptations are warmly welcomed via [Discussions](https://github.com/MiohalationM/zteplus/discussions) and Pull Requests!

---

## Highlights

- **🧰 Standalone SSH Toolbox (`ZTEPlus-Tool`)**: Works completely independently from the web dashboard on both phone and desktop. Auto-detects supported ZTE models over Wi-Fi, enforces a round-trip verified `config.bin` cold backup before writing, persists key-based Dropbear SSH, closes plaintext Telnet, disables silent stock OTA, and restores stock in one click.
- **📱 Phone-Only Setup & App Installation**: No PC or Ethernet cable required. Connect a phone (Android / iOS) to router Wi-Fi to backup, unlock SSH, and install the console — then manage the router and one-click install signed plugins straight from your mobile browser.
- **⚡ Zero-Flash, Multi-Core Scheduling & Full Hardware Offload**: Never touches read-only stock firmware partitions. Stock Wi-Fi 7 drivers, FFE/NPU hardware offload, and stock admin UI stay intact; automatically clears the stock launcher's CPU0 affinity pin, keeps logs/caches in RAM (`tmpfs`), and falls back to direct forwarding on faults.
- **🔒 LAN-First, Zero Telemetry & No Central Server**: No account registration, no analytics/tracking, and zero external web fonts/scripts — works completely offline on a pure LAN and **supports offline package updates and local plugin sideloading**. The router core uses pure Go stdlib with zero third-party dependencies for easy auditing.
- **🧩 Hot-Reload Plugin Ecosystem & USB Storage**: Install, configure, customize icons, start/stop, and uninstall `.rpkg` apps without rebooting. With the official shared runtime `zteplus-box`, most official lightweight packages are only **`9–30 KiB`** (Tailscale slim includes its core and weighs about **`3.65 MiB`**), plus bidirectional USB storage migration.
- **🛡️ Ready-to-Use Home Network Suite**: Built-in encrypted DNS (DoT/DoH), local domain filtering, per-device QoS, game-console direct bypass, Wake-on-LAN, and IPv6 firewalling.

---

## AI & MCP

Includes a built-in LAN **MCP (Model Context Protocol)** server and ready-to-use AI guides — whether you want to manage your router, build a new plugin, or add support for another ZTE model, you can hand the heavy lifting to your AI assistant:

- **Manage & Tune Your Router**: 33 built-in LAN MCP tools for diagnostics, stock `:80` admin controls, and backup-verified Wi-Fi/hardware tuning; installed plugins plug in automatically with pre-write snapshots and one-click rollback ([`Router Ops Guide`](skills/zteplus-router/SKILL.md) · [`API & MCP Docs`](docs/design/API-CONTRACT.md)).
- **Build New Plugins**: Hand the [`Plugin Guide`](skills/zteplus-plugin-adapt/SKILL.md) and MIT starter templates ([`plugins/README.md`](plugins/README.md)) to your AI assistant to generate lightweight Lua 5.1 (`3–20 KiB`) or static binary `.rpkg` apps and test them locally with `rpkg dev`.
- **Adapt New ZTE Models**: Have an unlisted retail or carrier `ZXHN` router? Share sanitized hardware probe output and follow [`Device Adapt Guide`](skills/zteplus-device-adapt/SKILL.md) + [`AGENTS.md`](AGENTS.md) so AI can help draft an isolated adaptation PR.

---

## Quick Start

Takes **3–5 minutes** while preserving existing WAN/PPPoE and Wi-Fi settings. You only need your router's stock admin password:

1. **Download `ZTEPlus-Tool`**: Grab the mobile or desktop build from [GitHub Releases](https://github.com/MiohalationM/zteplus/releases) or [`zteplus.org`](https://zteplus.org).
2. **Connect to Router Wi-Fi**: Launch `ZTEPlus-Tool`, enter the router IP (default `192.168.5.1`) and stock admin password. It automatically identifies the device profile and saves a round-trip verified `config.bin` cold backup.
3. **Choose Your Mode**:
   - **SSH-Only Mode (Toolbox Only)**: Skip the web console and only use `ZTEPlus-Tool` for cold backup, persistent key-based SSH, closing plaintext Telnet, and OTA protection.
   - **One-Click Full Suite**: Persist SSH and launch the web console at **`http://192.168.5.1:9099`**.

<details>
<summary><b>First-run system prompts &amp; where your backups are saved</b></summary>

- **Windows warning**: if Windows blocks the app, choose **More info → Run anyway**. Newer versions can update from inside the toolbox.
- **macOS "not notarized" warning**: first check the file's checksum against `SHA256SUMS.txt` on the Release page. Then choose **Open Anyway** in **System Settings → Privacy & Security**, and allow local network access when asked.
- **Backup location**: on desktop, cold backups and SSH private keys are saved in `Documents/ZTEPlus` and remain if you delete the toolbox. On Android and iOS, you can choose a backup folder in system storage, and copies sync there after a cold backup or SSH setup. You can also export the private key or a `.zip` archive at any time.
- **Wi-Fi only setup**: when temporary Telnet is first enabled, the router reboots for about 1 minute. **Do not cut the power.** When it is back, check that your device has reconnected to the router's Wi-Fi. The wizard then continues automatically.

</details>

---

## Screenshots

Want to explore the interface first? Try the [**interactive live demo at `zteplus.org/demo/`**](https://zteplus.org/demo/).

<table>
  <tr>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/toolbox-mobile.png"><img src="docs/assets/toolbox-mobile.png" alt="ZTEPlus-Tool Mobile" width="100%" /></a>
      <br /><sub><b>Mobile Toolbox</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-overview.png"><img src="docs/assets/mobile-overview.png" alt="Mobile Overview" width="100%" /></a>
      <br /><sub><b>Mobile Overview</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-devices.png"><img src="docs/assets/mobile-devices.png" alt="Mobile Devices" width="100%" /></a>
      <br /><sub><b>Device Control</b></sub>
    </td>
    <td width="25%" align="center" valign="top">
      <a href="docs/assets/mobile-dns.png"><img src="docs/assets/mobile-dns.png" alt="Mobile DNS and Filtering" width="100%" /></a>
      <br /><sub><b>Encrypted DNS &amp; Filter</b></sub>
    </td>
  </tr>
</table>

<table>
  <tr>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/toolbox-desktop.png"><img src="docs/assets/toolbox-desktop.png" alt="ZTEPlus-Tool Desktop" width="100%" /></a>
      <br /><sub><b>Standalone Desktop Toolbox</b></sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/plugin-market-light.png"><img src="docs/assets/plugin-market-light.png" alt="Plugin Market" width="100%" /></a>
      <br /><sub><b>Explore Market</b></sub>
    </td>
    <td width="33.3%" align="center" valign="top">
      <a href="docs/assets/ai-mcp-light.png"><img src="docs/assets/ai-mcp-light.png" alt="AI and MCP Center" width="100%" /></a>
      <br /><sub><b>AI &amp; MCP Center</b></sub>
    </td>
  </tr>
</table>

---

## Plugin Ecosystem

All 9 official plugins and the official shared runtime ([`zteplus-box`](https://github.com/MiohalationM/zteplus-plugin-box)) are open-sourced in standalone repositories under the **MIT License**. Install with one click from the built-in Plugin Market or sideload local `.rpkg` files offline:

- **Official Apps**: [`lan-speed`](https://github.com/MiohalationM/zteplus-plugin-lan-speed) · [`ddns`](https://github.com/MiohalationM/zteplus-plugin-ddns) · [`wireguard`](https://github.com/MiohalationM/zteplus-plugin-wireguard) · [`tailscale`](https://github.com/MiohalationM/zteplus-plugin-tailscale) · [`home-dns`](https://github.com/MiohalationM/zteplus-plugin-home-dns) · [`net-capture`](https://github.com/MiohalationM/zteplus-plugin-net-capture) · [`smart-qos`](https://github.com/MiohalationM/zteplus-plugin-smart-qos) · [`ssh-tunnel`](https://github.com/MiohalationM/zteplus-plugin-ssh-tunnel) · [`mcast-relay`](https://github.com/MiohalationM/zteplus-plugin-mcast-relay)
- **Full Catalogue & Plugin Development**: See [`plugins/README.md`](plugins/README.md) for package sizes, zero-compile Lua 5.1 / Go templates, and self-hosted GitHub Release publishing (no central approval required).

---

## Supported Models

Covers mainstream ZTE **Wentian (问天), Xuntian (巡天), Qingtian (晴天), and Xingyun (星云)** router series across Full / Compact, 256 MiB Lite (Beta), and Toolbox-only tiers — `ZTEPlus-Tool` detects board IDs and capabilities automatically:

- Full model list, minimum firmware requirements & hardware notes → [**Compatibility Matrix**](docs/COMPATIBILITY.md) · [**Hardware Profiles**](docs/devices/README.md) (benchmarks in [`DEVICE-VALIDATION.md`](docs/design/DEVICE-VALIDATION.md))
- Own another retail or carrier `ZXHN` ZTE router? → Open a [**Device Adaptation Request**](https://github.com/MiohalationM/zteplus/issues/new?template=device_adaptation.yml) or submit a sanitized PR using [`AGENTS.md`](AGENTS.md) & [`docs/DEVICE-ADAPTATION.md`](docs/DEVICE-ADAPTATION.md)

---

## Restore & Maintenance

Everyday maintenance and recovery can be done in one click from `ZTEPlus-Tool`. For full troubleshooting, see the [`Installation and Restore Guide`](docs/INSTALL-AND-RESTORE.md) (Chinese).

- **Forgot console password**: Click **Reset Console Password** inside `ZTEPlus-Tool`.
- **Online or Offline Upgrade & Config Recipes**: Use one-click online updates in **System & Maintenance**, **drag-and-drop a signed `.xz` package for offline upgrades**, or upgrade in-place via `ZTEPlus-Tool`. `.zteplus` backups include secret-free plugin configuration recipes for on-demand restore after migrating or resetting.
- **Upgrade stock ZTE firmware**: **Do not run Full Factory Restore (彻底还原) first.** We recommend running **Standard Uninstall, Keep SSH (标准卸载，保留 SSH)** in `ZTEPlus-Tool` → upgrade in stock admin UI → save a fresh `config.bin` backup → reinstall ZTEPlus.
- **Multiple ZTE routers & EasyMesh**: For normal use, install only on the primary router; this covers the whole home. To use a secondary router as an extra plugin host (to share flash and memory load), install on it while it is standalone, then add it back to the Mesh. Disable AdBlock and custom DNS upstreams on the secondary router to avoid conflicts. See [`Multiple routers and EasyMesh`](docs/INSTALL-AND-RESTORE.md#36-多台中兴路由器与-easymesh-组网) (Chinese).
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
- Every write to router `/Plugin` or `/status` enforces a strict **≥ 2.5 MiB free-space floor**.

</details>

---

## Credits & Support

> Thank you to everyone who has contributed to ZTEPlus in any way — whether or not your name appears in the contributors list, you are part of this open-source ecosystem.

Heartfelt thanks to every [**code contributor**](https://github.com/MiohalationM/zteplus/graphs/contributors), **open-source plugin developer**, **community member who suggested features, reported bugs, or tested hardware**, upstream open-source projects, and every **voluntary sponsor** — view the full [**Credits & Sponsors List**](docs/SPONSORS.md).

Maintained independently in spare time with zero paywalls. If ZTEPlus saved you hours of tinkering, voluntary support via [**Afdian**](https://afdian.com/a/miohalation) or the WeChat reward QR below helps buy the author a coffee or chip in for AI subscriptions (add a nickname note to be credited as requested; unnoted real names are masked to only the last character — see [**rules & list**](docs/SPONSORS.md)).

<a href="docs/SPONSORS.md"><img src="docs/assets/sponsor-wechat.png" height="160" alt="WeChat Reward QR (Miohalation)" /></a>

<sub>Core is licensed under <a href="LICENSE">GNU GPL v3.0</a>; official plugins and shared runtimes are licensed under MIT (full notices in <a href="THIRD_PARTY_NOTICES.md">THIRD_PARTY_NOTICES.md</a>). Join <a href="https://github.com/MiohalationM/zteplus/discussions">GitHub Discussions</a>, <a href="https://linux.do">LINUX DO</a>, or QQ Group <code>1020223454</code>. Independent community project not affiliated with ZTE Corporation; provided "AS IS" strictly for user-owned devices on your own LAN with your stock admin password — always back up <code>config.bin</code> first and read the <a href="docs/DISCLAIMER.md">Disclaimer</a>.</sub>