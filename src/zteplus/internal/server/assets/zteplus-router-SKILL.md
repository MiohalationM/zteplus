---
name: zteplus-router
description: Diagnose connectivity, DNS, adblock, LAN/device, traffic, WOL/IPv6/HA/SecGuard, and stock Wi-Fi/FFE/hardware issues and optimize router parameters safely on ZTE routers (BE3600 Pro / BE5100 / BE5100 Pro+ / BE6800 Pro+ / BE7200 Pro+ / BE7200 Max / 星云 MAX / AX3000 E2631 / AX3000 Pro+ SR6110 / AX5400 Pro+ SR6211 & compatible models) running ZTEPlus via MCP or zteplus-tool ctl.
---

# ZTEPlus Router Operations Playbook (Multi-Model ZTE Routers)

Use this skill whenever troubleshooting a site/app failure, inspecting packets/DNS/firewall/Wi-Fi/FFE hardware performance, tuning DNS/adblock/devices/utilities/stock radio parameters, or managing configuration snapshots on a ZTEPlus router.

> **Clean Edition Scope**: ZTEPlus (`v2.0.0` baseline) ships with zero bundled forwarding/tunnel cores, zero third-party firmware images, and no subscription features. All playbooks cover encrypted DNS (DoT/DoH), general privacy/malicious/tracking domain filtering, LAN/device policies, traffic monitoring, WOL, IPv6, Home Assistant bridge, SecGuard, diagnostics, configuration snapshots, and stock Wi-Fi/FFE/hardware tuning.

## 1. Verified Models, Hardware Tiers & Hard Redlines

- **Hardware budget (`hwprofile`) & registered models (12; 11 fully verified, BE7200 Max partial; AX1500 `SR6001_T` and AX3000T `E2631_T` are Tier-1 `tier1_config` toolbox-only)**:
  - **Compact (`256 MiB` RAM, `/Plugin` `30 MiB` — BE3600 Pro / `ZXSLC SR7011`, `V1.0.0.2B4.8000+`)**: Dual-core Cortex-A53 (`ZX279129`, ARMv8 hardware `aes_ce` — prefer AES-128-GCM / TLS 1.3 AES), `Linux 6.1.33`, `MT7993` Wi-Fi 7, `QDCfg` + `uuplugind` autostart (router mode only; skipped in bridge mode), Layout 2 Direct-ELF mode, `32 MiB` tmpfs, `64 MiB` cgroup / `24 MiB` Go heap, 250k adblock / 4,096 DNS cache / 3 snapshots (`memory_low` 16 MiB / adblock heavy-task floor 18 MiB).
  - **Standard (`512 MiB` RAM — BE5100 / `ZXSLC SR7100`, BE5100 Pro+ / `ZXSLC SR7110` (`E3710P`), BE6800 Pro+ / `ZXSLC SR7310`, `/Plugin` `30 MiB`, `V1.0.0.4B8.8000+`; wired-only 星云 MAX / `ZXSLC SR1010`, `/Plugin` `40 MiB`, `V1.0.0.2B7.8000+`, 5×2.5G + USB 3.0, no local Wi-Fi — `WLANBase.VirtualCard=1` guarded fail-closed)**: Dual-core Cortex-A53 @ 1.0 GHz (`ZX279133`, no ARMv8 `aes_ce`), `Linux 5.4`, `MT7992` Wi-Fi 7 (or wired-only on SR1010), `PluginInfo` autostart, ~240–302 MiB steady available (no swap), `128 MiB` cgroup budget, 800k adblock / 8,192 DNS cache / 5 snapshots.
  - **Pro (`1 GiB` RAM — BE7200 Pro+ / `ZXSLC SR7410`, `/Plugin` `42 MiB`, `V1.0.0.7B4.8000+` / `8B4`; BE7200 Max / `ZXSLC SR7420`, `/Plugin` `64 MiB`, `V1.0.0.2B4.8000`, install/reboot verified, uninstall/restore pending)**: Qualcomm dual-core A53 @ 1.5 GHz (no `aes_ce`), `Linux 5.4`, Qualcomm Wi-Fi 7 MLO (`wlanconfig`/`apstats`), `PluginInfo` autostart, `96 MiB` tmpfs, `256 MiB` cgroup budget, 1.5M adblock (`14 MiB` flash budget) / 24,576 DNS cache / 10 snapshots.
  - **`ZTEPlus-Lite (Beta)` (`lite_beta`, no `/Plugin` — AX3000 / `ZXHN E2631` (`E1630`) `V1.0.0.7B6.8000+`/`8B8`, AX3000 Pro+ / `ZXSLC SR6110` `V1.0.0.5B7.8000+`, & AX5400 Pro+ / `ZXSLC SR6211` (`E3630V10a` shared baseboard) `V1.0.0.7B6.8000+`, Lite `0.2.1-beta`)**: 32-bit `armv7l` soft-float `ZX279128S` (E2631, `Linux 4.1.25`, no VFP/NEON/`cgroups`; 35k adblock / 2,048 DNS cache / `GOMEMLIMIT=20MiB`), 64-bit `aarch64` `ZX279133` (SR6110, `Linux 5.4.196`, `256 MiB` DDR, 2×2.5G + 2×1G, `MT7916`), or 64-bit `aarch64` quad-core `ZX279132` (SR6211, `Linux 4.1.25`, `512 MiB` DDR / `327 MiB` kernel-visible, 2×2.5G + 3×1G, dual Qualcomm Wi-Fi 6; both ARM64 Lite models use 100k adblock / 4,096 DNS cache / `GOMEMLIMIT=28MiB`), isolated `/status/zteplus-lite` + `/owdptsplugin/bin/owdpts` autostart (`>= 2.50 MiB` free on `/status`). `0.2.1-beta` supports both `zteplus-lite-arm5.xz` and `zteplus-lite-arm64.xz`, live `/dev` self-heal, dynamic per-arch single-slot `.rpkg` validation, native hand-rolled RFC 8484 DoH (without `net/http`) alongside DoT/UDP DNS, pure-`/proc` WAN speed/daily traffic/conntrack/FFE telemetry, adblock with readable Chinese download diagnostics, online devices/`bypass_macs`, per-device `ZTEPLUS_PAUSED` internet pause (IPv4+IPv6 with self-lockout guard and fail-closed restore residue cleanup), Hosts, WOL, UU safe pause, and offline `:9099` console; **no AI MCP server and no stock Wi-Fi/FFE tuning**.
  - **Tier 1 Toolbox-Only (`tier1_config`, `AutostartMode: none` — 巡天青春版 AX1500 / `ZXSLC SR6001_T` (`SR6001T`), `V1.0.0.4B3.8000`; 巡天 AX3000T / `ZXHN E2631_T` (`E2631T`), `V1.0.0.8B6.8000`)**: 32-bit `armv7l` soft-float `ZX279128R/S`, `Linux 4.1.25`, `128 MiB` DDR (`SR6001_T` has `4 MiB` `/Plugin` with non-root `uid=500` Telnet; `E2631_T` has `64 MiB` flash, no `/Plugin`, and root `uid=0` Telnet), no plugin autostart daemon. Supported exclusively by `ZTEPlus-Tool` (`config.bin` cold backup/round-trip, LAN Telnet toggle via `config.bin`, factory restore); **no persistent SSH, no ZTEPlus-Lite, and no ZTEPlus / AI MCP**.
- **Hardware capability check (`aes_ce`)**: Always inspect `router_status` and `stock_hardware_perf` before recommending hardware/crypto or CPU affinity changes.
- **Flash & zero-wear rule**: Keep `/Plugin` (or `/status` on Lite) **`>= 2.5 MiB` (`2,621,440 B`) free** at all times. Logs, DNS ring buffers, caches, and captures run in `tmpfs`; stay within `MaxDNSHosts = 256`, `MaxDNSUpstreams = 12`.
- **Dataplane & FFE/NPU offload caveat**: Stock `ip_forward=0` + FFE hardware offload remain intact for established direct LAN<->WAN flows (`br0`/WAN captures always see DNS `:53`, TCP SYN/SYN-ACK, TLS ClientHello, ICMP Reject, and `:1054`/`sidestore` packets, while established FFE-offloaded direct flows bypass Linux slowpath). No `TPROXY`, `nftables`, or `ipset`.
- **DNS pipeline (`:53` -> `:1054` -> stock `:53` / optional plugin DNS hook)**:
  - `:1054` (`real`): Unified LAN encrypted DNS resolver (DoH/DoT/UDP upstreams + LRU cache + LAN `dns.hosts` + AdBlock filtering + per-device bypass + optional plugin DNS upstream forwarding with circuit-breaker fallback), falling back to stock `:53` when `stock_fallback: true`.
  - `anti_dot` blocks TCP `:853` to stop encrypted-DNS bypass of router filtering. Always keep `>= 1` reachable upstream or `stock_fallback: true`.
  - `ZTEPLUS_DNS6_GUARD` rejects LAN IPv6 `:53` (and `:853` when `anti_dot` is enabled) so dual-stack clients immediately use the router's filtered IPv4 DNS instead of leaking to stock `fe80::5:53`, while keeping domestic IPv6 direct traffic intact.
- **Per-device policies**: Manage per-device adblock bypass, bandwidth limits, scheduled/instant internet pause, and `direct_clean` (recommended for game consoles PS5/Switch/Xbox and UU/Wanchen accelerators).
- **Safety boundaries**: Admin password, sessions, AI token, `ha_token`, self-update, plugin binaries, installation approvals and local plugin inputs, Wi-Fi passwords/SSIDs, WAN PPPoE credentials, MTD partitions, and management port forwards (`22/23/53/80/443/8085/8086/9099`) are excluded from AI forever. Upgrades do not lock `:9099` into read-only mode (the console shows a non-blocking confirm/rollback banner while `update_pending` is true). Never pause the caller's own device IP.

## 2. MCP-First Strategy & CLI Fallback

1. **MCP-first (preferred)**: Call the connected ZTEPlus MCP server directly (**30** router tools across 3 permission tiers: **18** Level-1 read-only diagnostic/telemetry tools, **6** Level-2 standard ZTEPlus write tools, and **6** Level-3 stock router tuning tools unlocked by explicit owner opt-in (`allow_write` + `allow_stock_tuning`) in `:9099` with 60s readiness-aware auto-rollback). Check `tools/list` to confirm enabled tools; read `zteplus://status`, `zteplus://config`, or `zteplus://guide` for fast context.
2. **CLI fallback (`zteplus-tool ctl` & rescue)**: When MCP is not attached, shell out to `zteplus-tool ctl` (auth via `zteplus-tool ctl login --url <router> --token <token>` or `ZTEPLUS_URL` / `ZTEPLUS_AI_TOKEN`):
   - Diagnostics: `status`, `doctor`, `dns-logs`, `adblock-lookup <domain>`, `capture`, `probe <target>`, `logs`, `iptables`, `export`, `tools`.
   - Generic tool call: `zteplus-tool ctl call <tool> '<json>'` (or `--args-file -` via stdin).
   - Stock tuning SSH rescue: `zteplus-tool --cli rollback-stock-tuning` (SSH rescue rollback even if `:9099` is down); `zteplus-tool --cli unlock-stock-tuning` writes an optional diagnostic attestation record only (not required to enable Level-3 in `:9099`).

## 3. Site-Failure Diagnosis Tree

Follow this order to isolate root cause with minimal router load:

1. **Baseline health**: Call `router_status` and `router_doctor`. Check `safe_mode`, RAM/JFFS2 headroom, DNS listener health, and `update_pending`. On 2.x full hosts, request `router_status(include_plugins=true)` for the read-only plugin diagnostics (`storage_location`, `health_state`, sanitized `runtime_summary`, `missing_dependency`, `depended_by`, `prev_bytes` / `internal_prev_bytes` recoverable rollback backup size, `schedule`/`last_run_at`/`last_run_ok`/`next_run_at`, active dynamic ports `active_admin_port`/`active_dns_port`/`active_redirect_tcp`/`active_redirect_udp`), read-only `usb_storage` (Beta) status, and `pending_plugin_recipes_count` (integer count only; also available via `router_status(include_usb=true)`). In `v2.2.0+`, the web console groups `ssh-tunnel`, `wireguard`, and `tailscale` under the top-level `remote` sidebar category (「远程访问」) without duplicate sidebar entries, and places contextual extension cards inside `network`, `adblock`, and `traffic`. Use `router_logs(source="timeline")` for operations and outcomes. Follow `next_cursor` even on an empty filtered page. Discard older pages on a gap. Do not infer business health from an accepted package or listener.
2. **DNS & AdBlock check**:
   - Call `adblock_lookup` for `<domain>` to check adblock hits and `dns.hosts` overrides.
   - Call `dns_logs` (`domain`, optional `client`, `errors_only`). Inspect `action`, `rcode`, `upstream`, `cached`, and `answers` (`NXDOMAIN` / `SERVFAIL` / blocked IP / real IP).
3. **Active reachability probe**: Call `net_probe` with `{target, mode: "direct", http_head: true}` to inspect `:1054` / stock `:53` resolutions alongside direct reachability.
4. **Device & firewall policy**:
   - Call `devices_list` (`query: client_ip`) to verify `adblock_bypass`, bandwidth limits, `direct_clean`, and `internet_paused`.
   - Call `traffic_stats` if throughput or saturation is suspected.
5. **Deep packet / firewall inspection (only if still unclear)**:
   - Call `router_iptables_stats` (`include_conntrack: true`, optional `client_ip`/`port`).
   - Run a short, scoped `net_capture` (`iface: "br0"`, `duration_sec: 5..10`, filter by `client_ip`/`port`/`domain_contains`; keep the FFE caveat in mind).
   - Tail `router_logs` (`source: "daemon"|"alerts"`).

## 4. Network Optimization Workflow

1. **Read current state**: Call `config_export`, plus `dns_status`/`dns_probe`, `adblock_status`, `traffic_stats`, or `devices_list` as relevant.
2. **Snapshot & preview before mutating**:
   - Check existing on-router snapshots with `config_backups_list` (budgeted per hardware tier; pinned `baseline` preserved against rotation) or create one via `config_backup` before major experiments.
   - For multi-section or declarative changes, ALWAYS call **`config_push` with `dry_run: true`** (default) first. Inspect `valid`, `changes`, `warnings`, and `validation_errors`.
   - Summarize the diff and confirm with the user for impactful changes (device pauses, DNS upstream overhauls, bulk adblock changes).
3. **Apply cleanly**:
   - Execute `config_push` with `dry_run: false` and **`auto_backup: true`** (creates a pre-change safety snapshot on the router automatically; only run when `valid: true`), OR use a targeted write tool:
     - Snapshots: `config_backup` (create / restore / pin / delete on-router snapshots for instant rollback).
     - DNS: `dns_update` (upstream tuning, `anti_dot`, `add_hosts`/`remove_hosts`, `clear_cache`).
     - AdBlock: `adblock_control` (`whitelist_add` for false positives, `blacklist_add`, `pause`, `apply_bundle`, `refresh_all`, `undo`).
     - Devices & Utilities: `device_update` (set consoles/UU to `direct_clean`, limits, pauses), `utilities_manage` (SideStore, WOL, IPv6 dynamic prefix rules, Home Assistant bridge, SecGuard, clock sync).
4. **Stock Router Joint Tuning (Level 3 — only when unlocked)**:
   - Start with Level-1 read-only telemetry: `stock_wifi_status`, `stock_hardware_perf`, `stock_csp_inspect`.
   - Always preview Level-3 mutations with `dry_run: true` (default) first and summarize the exact diff/warnings to the user.
   - Apply one transaction at a time (`dry_run: false`). Changes run in RAM with two-stage readiness-aware auto-rollback (Stage 1 waits for radio/DFS UP; Stage 2 counts down for explicit confirmation; never persists to flash before confirm).
   - Verify connectivity, then call `stock_tuning_control(action: "confirm", transaction_id: ...)` (or `cancel` / `rollback_all`). If the router console becomes unreachable, recover manually in ZTEPlus-Tool or with `zteplus-tool --cli rollback-stock-tuning`.
5. **Re-verify**: Run `net_probe`, `dns_logs`, `adblock_lookup`, or `router_doctor` immediately after applying to confirm the fix took effect without regressing DNS or flash/RAM headroom.

## 5. Common Symptoms -> Fast Checks

| Symptom | First Tools to Run | Typical Fix |
|---|---|---|
| Single site/app fails to load | `adblock_lookup` -> `dns_logs` -> `net_probe` (`mode:"direct"`) | False-positive adblock -> `adblock_control` (`whitelist_add`); temporary check -> `pause` 5–15 min. |
| Slow or failing DNS resolution | `dns_logs` + `dns_status` + `dns_probe` | Switch to fastest reachable encrypted upstreams in `dns_update`, keep `stock_fallback: true`, then `clear_cache: true`. |
| Ad filtering bypassed by phones/browsers | `dns_status` + `router_iptables_stats` | Ensure `anti_dot: true` and verify `ZTEPLUS_DNS6_GUARD` blocks LAN IPv6 `:53`/`:853` leaks to `fe80::5:53`. |
| High CPU / slow LAN or Wi-Fi throughput | `traffic_stats` + `router_status` + `stock_wifi_status` + `stock_hardware_perf` | Check channel interference/width, FFE offload counters, and top-talker devices; preview Level-3 tuning with `dry_run: true` if unlocked. |
| Console NAT strict / UU accelerator broken | `devices_list` + `stock_csp_inspect` | Call `device_update` with `role: "direct_clean"` (and `uu_coexist: true` if needed). |
| WOL / IPv6 / SideStore / HA / SecGuard issue | `utilities_manage` + `router_logs` (`source:"daemon"`) | Confirm target MAC/broadcast, IPv6 prefix rules, HA endpoint/token status (never echo tokens), and SecGuard alerts. |
| Write tool returns `isError` | `router_status` / `tools/list` | If read-only mode or Level-3 disabled, ask user to enable write access (or `allow_stock_tuning`) in Web UI. On non-ZTE generic platforms (`GenericAdapter` via `internal/platform`), `features.stock_tuning` is `false` and Level-3 stock tuning stays unsupported/locked by design. |
| Low `/Plugin` flash (`< 2.5 MiB` free) or plugin install fails on space | `router_status(include_plugins=true)` + `router_doctor` | Inspect `prev_bytes` across installed plugins and system update backup state. Point the owner to the inline space cleanup panel in Plugin Center / Market (`DELETE /api/v1/rpkg/{id}/rollback` for plugin rollback backups, `DELETE /api/v1/system/update/backup` for old host binary backup), or switching standalone official plugins to lightweight mode once `zteplus-box` is installed. Note `v2.2.0` fixes `xz_runtime` double-counted flash preflight. |
| Plugin shows `waiting_usb` / `usb_detached` | `router_status(include_plugins=true)` + `plugin_status_<id>(include_logs=true)` | Inspect `usb_storage` (`bound_volume_id`, `mount_point`, `free_bytes`, `no_exec`) and `storage_location`. Reconnect/rebind the USB volume in the Web console; on `noexec` FAT32/exFAT drives, binaries stage into tmpfs `.exec-cache`. |
| Plugin fails with `missing_dependency` / `runtime_outdated` / `runtime_unavailable` or after backup restore | `router_status(include_plugins=true)` | For `runtime_outdated` (`reason: "missing"\|"outdated"`), install or upgrade the required `kind: "runtime"` package (`zteplus-box`; `v2.2.0+` chains the upgrade in Web UI and sorts runtime packages first during auto-updates and backup recipe restore). For `runtime_unavailable` (`reason: "usb_detached"\|"quarantined"`), reconnect or inspect the USB volume rather than upgrading the runtime. Note `depended_by` before removing the common runtime. After backup/snapshot restore, check `pending_plugin_recipes_count` — restores **never** auto-download plugins (owner installs/applies manually). |
| Cold-boot SNTP / DNS / feed refresh / plugin startup delay or HTTPS plugin UI `Origin` error | `router_status` + `router_doctor` + `router_logs(source="daemon")` | `v2.2.0` adds direct-IP SNTP fallbacks, loopback `127.0.0.1:$RPKG_DNS_PORT` DNS fallback when `/etc/resolv.conf` points to `[::1]:53` at cold boot, WAN-wait deferral for plugin startup & ad feeds, factory `/dev` preservation across `devtmpfs` mounts, and `sameOrigin` HTTPS reverse-proxy support for plugin UI writes (still rejecting empty or cross-origin `Origin`). |
| User asks about upgrading stock ZTE firmware (or already clicked Update in `192.168.5.1`) | `router_status` | **NEVER recommend `restore full` before stock OTA** (deleting SSH risks lockout if the new firmware closes Telnet). Recommend: export `.zteplus` config -> standard uninstall keeping SSH -> manual upgrade in `192.168.5.1` -> re-inspect & take a fresh `config.bin` backup for the new firmware in `ZTEPlus-Tool` -> reinstall. If the user already clicked Update directly in stock UI, reassure them: `/Plugin` & SSH live on a separate partition (and `init.sh` fails safe to stock internet on crash), optional attestation telemetry flags firmware mismatch; ask them to run `ZTEPlus-Tool` inspect + backup for the new firmware and re-check silent-upgrade switches. |

### Read-only CSP and WAN diagnosis

`stock_wifi_status`, `stock_hardware_perf` and `stock_csp_inspect` are Level 1 tools. Diagnosis needs no write permission or Level-3 opt-in. Report observations, uncertainty, and a manual next step. For manual changes, point the owner to **管理 → AI 与 MCP → 打开原厂管理页**. Use only the stock home page. Never guess a model-specific deep link.

Use `stock_csp_inspect(table=...)` on one supported table at a time. Availability depends on firmware. Never request a full table dump when fields are absent.

- WAN and Internet detection — `WANC`, `WanAddrStatus`, `WanDetectStatus`, `WANCIP` (DHCP/static), `WANCPPP` (PPPoE).
- LAN, forwarding and QoS — `DHCP4sPool`, `DHCP4sStaticAddr`, `DHCPSHostInfo`, `NatPtMapping`, `FWPM`, `UPnPCfg`, `UPnPPortMap`, `QOSBasic`, `dynQoS`.
- Radio and device services — `DevInfo`, `WLANBase`, `WLANAD`, `LEDCfg`, `LedTimerCfg`, `PluginInfo`, `QDCfg`, `CloudServer`, `TimeUpgrade`, `Upgrade`, `SambaCfg`.

Use `stock_hardware_perf.ethernet` for wired carrier, driver speed and duplex when reported, plus cumulative RX/TX errors and drops. Compare two samples. Missing counters or speed mean unknown. Avoid assigning WAN/LAN roles by interface number. Check `ipv4_default_route` as one observation from the kernel main table. It cannot establish stock DNS readiness or explain policy routing by itself.

Start with `stock_wifi_status(summary_only=true)` and `stock_hardware_perf(include_network=true)`. The first returns per-band samples without device identifiers. Weak RSSI (≤ -75 dBm) and low SNR (< 20 dB) use separate valid sample counts. RX/TX minima may come from different clients. Compare two samples before attributing slowness. Request client details only for a specific need.

The second adds network observations. Missing means unknown. A global address on br0 does not prove prefix delegation. IPv6 default route presence does not prove Internet connectivity. station_links counts readable local apcli carriers only. Never infer Mesh node count, outages or wired backhaul. DHCP range totals include configured ranges regardless of enable state. Unique host-table addresses may be stale or static. Never derive free leases. clock.sntp_applied means ZTEPlus moved the clock forward on its last check. False does not prove a clock fault or reveal stock NTP settings. Check the stock home page for uncertain results.

**BE5100 Internet LED stuck red on V1.0.0.4B8.8000 (4B8)**

1. Check `WanDetectStatus`, then use `WANCIP` and `WANCPPP` to identify the main connection and whether it is routed or bridged. These three tables expose only fields explicitly allowed for each table. Missing address or DNS fields do not indicate missing connectivity.
2. On this firmware, `WanDetectStatus.Enable=0` is the factory default. At startup `cspd` skips the `wan_detect` HTTP probe. Leave that setting unchanged during diagnosis.
3. With `Enable=0`, `integrate_mgr` (`ProInterLEDStatus`) turns the LED green if the main IPv4 WAN has an address, a default route **and** valid IPv4 WAN DNS visible to the stock system (`IsV4DNSOKByWANCID`), or if IPv6 is fully ready. Otherwise the LED remains red.
4. Check those conditions on the stock WAN status page locally. Ask only which checks passed. Successful ZTEPlus DNS resolution does not establish that the stock firmware sees valid WAN DNS. `v2.2.0` also preserves factory `/dev` nodes across `devtmpfs` mounts, converges cold-boot SNTP/DNS/WAN startup, and syncs `LedTimerCfg` when stock LED preferences change. Verify other firmware independently.

**Health center, plugin notifications and automation (Full)**

With the owner's permission for active WAN and DNS probes, use `router_doctor` to read the four checks and optional `health`, `previous` and `automation_history`. For passive inspection only, use the local Health Center or read-only stock summaries. Compare samples only within the same epoch with nondecreasing uptime and sequence. A rollback file alone does not establish recoverability. Missing plugin counts are unknown. Event delivery means a mailbox update, not plugin acknowledgement. Rules, plugin subscriptions and their removal are controlled by the owner in the console. Never request subscription selectors. On `v2.0.2+`, plugins can also push alerts through the loopback host notification bridge (`RPKG_NOTIFY_URL` / per-instance `RPKG_NOTIFY_TOKEN`, zero channel secret exposure to plugins) directly to the router's configured Bark/Telegram/PushPlus/ServerChan/Webhook channels; inspect `router_logs(source="daemon", contains="plugin notify")` alongside `plugin_status_<id>(include_logs=true)` when troubleshooting plugin notification delivery.

## 6. MCP Tool Quick Reference (30 Router Tools)

Optional `plugin_status_<id>` tools are separate from built-ins. An administrator grants each one in the plugin center. Refresh `tools/list` after a change. An approved plugin exposes its read-only diagnostic tool even when stopped, backing off, failed, `waiting_usb`, or `usb_detached` so startup errors and crashes can be diagnosed. It accepts optional `include_logs` (boolean, default `false`) to attach up to the last 30 lines (<= 4 KiB) of secret-redacted in-memory stdout/stderr logs, and reports host-observed state, memory, `cgroup_active`, `cpu_affinity`, `crash_count`, `last_error`, `health_state`, sanitized `runtime_summary` (secret-redacted and capped via `rpkghost.SanitizeMCPSummary`), and network hook counters. It cannot install, command, or configure a plugin. Identify the publisher and revision when reporting a result.

- **Cross-vendor platform note (`internal/platform`)**: ZTE stock-firmware routers run `ZTEAdapter` (`stock_tuning` supported when owner opts in). Generic Linux/OpenWrt hosts run `GenericAdapter`, where `stock_tuning` degrades cleanly (`features.stock_tuning: false`, Level-3 tools unavailable) while DNS, adblock, devices, and `.rpkg` plugins keep working.

- **Router Level-1 Read (18)**: `router_status`, `router_doctor`, `router_logs`, `router_iptables_stats`, `traffic_stats`, `dns_logs`, `adblock_status`, `adblock_lookup`, `net_capture`, `net_probe`, `dns_status`, `dns_probe`, `devices_list`, `config_export`, `config_backups_list`, `stock_wifi_status`, `stock_hardware_perf`, `stock_csp_inspect`.
- **Router Level-2 Standard Write (6)**: `dns_update`, `adblock_control` (supports presets/slots/bundles/undo/whitelist/blacklist), `device_update`, `utilities_manage` (SideStore, WOL, IPv6 rules, Home Assistant bridge, SecGuard, clock sync), `config_backup` (on-router snapshots with pinned `baseline` & hot restore), `config_push` (`dry_run: true` by default, supports `auto_backup: true`).
- **Router Level-3 Stock System Tuning (6, default locked)**: `stock_runtime_tune`, `stock_wifi_tune`, `stock_dhcp_leases`, `stock_port_forward`, `stock_system_prefs`, `stock_tuning_control`.
- **Desktop bridge**. `zteplus-tool mcp` only forwards authorized router operations. The six old `companion_*` calls are retired. For manual recovery, use ZTEPlus-Tool to restore stock networking first, repair the host with plugins stopped, then select removal or rollback. Never infer the cause of an outage from plugin self-reports.
- **Resources / Prompts**: `zteplus://status`, `zteplus://config`, `zteplus://guide`; prompts `diagnose-site`, `optimize-network`, `diagnose-plugin`.
