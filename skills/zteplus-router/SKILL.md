---
name: zteplus-router
description: Diagnose connectivity, DNS, adblock, proxy, and stock Wi-Fi/FFE/hardware issues, optimize routing or stock router parameters safely, and migrate Loon/Clash/Surge/Shadowrocket rules on ZTE routers (BE5100 / BE7200 Pro+ & compatible models) running ZTEPlus via MCP or zteplus-tool ctl.
---

# ZTEPlus Router Operations Playbook (Multi-Model ZTE Routers)

Use this skill whenever troubleshooting a site/app failure, inspecting packets/DNS/connections/Wi-Fi/FFE hardware perf, tuning routing/DNS/adblock/devices/stock radio parameters, or migrating client proxy rules onto a ZTEPlus router.

## 1. Hardware Tiers & Hard Redlines

- **Hardware budget (`hwprofile`)**:
  - **Standard (512 MiB RAM, e.g. BE5100 / ZXSLC SR7100)**: Dual-core Cortex-A53 @ 1.0 GHz (no ARMv8 AES-CE — prefer ChaCha20-Poly1305), ~249 MiB steady available (no swap), `meow-rs` pinned to CPU1 under `128 MiB` cgroup, 800k adblock / 8,192 DNS cache / 5 snapshots.
  - **Pro (1 GiB RAM, e.g. BE7200 Pro+ / ZXSLC SR7410)**: Dual-core Cortex-A53 @ 1.0 GHz (no AES-CE), QCN6224 Wi-Fi 7 MLO, `256 MiB` core cgroup, 1.5M adblock (`14 MiB` flash budget) / 24,576 DNS cache / 10 snapshots. Always inspect `router_status` and `stock_hardware_perf` first.
- **Flash & zero-wear rule**: Keep `/Plugin` **>= 2.5 MiB free** at all times. Logs, DNS ring buffers, caches, and captures run in `64 MiB tmpfs`; never import oversized rule lists onto flash (`MaxCustomRuleSets = 16`, `MaxDNSHosts = 256`, `MaxDNSUpstreams = 12`).
- **Dataplane & FFE/NPU offload caveat**: Default `hybrid` mode keeps stock `ip_forward=0` + FFE hardware offload for established direct LAN<->WAN flows (`br0`/WAN captures always see DNS `:53`, TCP SYN/SYN-ACK, TLS ClientHello, ICMP Reject, and all proxied/`:1054`/`:1055`/`tun0`/`sidestore` packets, but established direct FFE flows bypass Linux slowpath). No `TPROXY`, `nftables`, or `ipset`; `iptables` is v1.4.13.
- **DNS pipeline (`:53` -> `:1055` -> `:1054` -> stock `:53`)**:
  - `:1055` (`smart`): Fake-IP (`198.18.0.0/15`), Adblock, LAN `dns.hosts`, and split policy.
  - `:1054` (`real`): Real-IP optimiser (domestic UDP/DoH/DoT + overseas DoH/DoT via proxy + LRU cache), falling back to stock `:53`.
  - `anti_dot` blocks TCP `:853`; `quic_reject` rejects UDP `:443` on proxied flows to prevent bypass/HTTP3 stalls. Always keep >=1 domestic upstream or `stock_fallback: true`.
- **Per-device roles**: `smart` (split + adblock), `adblock_only` (real-IP direct + adblock), `direct_clean` (pure direct — **mandatory for game consoles PS5/Switch/Xbox and UU/Wanchen accelerators**), `global` (all proxied).
- **Safety boundaries**: Admin password, sessions, AI token, `ha_token`, self-update, `.cpk` binaries, Wi-Fi passwords/SSIDs, WAN PPPoE credentials, MTD partitions, and management port forwards (`22/23/53/80/443/7890/7892/8085/8086/9090/9099`) are excluded from AI forever. HTTP `423 update_pending_readonly` blocks writes during upgrade trials (read tools still work). Never pause the caller's own device IP.

## 2. MCP-First Strategy & CLI Fallback

1. **MCP-first (preferred)**: Call the connected ZTEPlus MCP server directly (**38** router tools across 3 permission tiers: **21** Level-1 read-only diagnostic/telemetry tools, **11** Level-2 standard ZTEPlus write tools, and **6** Level-3 stock router tuning tools locked behind `ZTEPlus-Tool` firmware-bound cold-backup attestation + admin opt-in; plus **6** local companion lifecycle/rescue tools when bridged through `zteplus-tool mcp`). Check `tools/list` to confirm enabled tools; read `zteplus://status`, `zteplus://config`, or `zteplus://guide` for fast context.
2. **CLI fallback (`zteplus-tool ctl` & rescue)**: When MCP is not attached, shell out to `zteplus-tool ctl` (auth via `zteplus-tool ctl login --url <router> --token <token>` or `ZTEPLUS_URL` / `ZTEPLUS_AI_TOKEN`):
   - Diagnostics: `status`, `doctor`, `dns-logs`, `adblock-lookup <domain>`, `connections`, `capture`, `probe <target>`, `logs`, `iptables`, `export`, `tools`.
   - Generic tool call: `zteplus-tool ctl call <tool> '<json>'` (or `--args-file -` via stdin).
   - Stock tuning unlock / SSH rescue: `zteplus-tool --cli unlock-stock-tuning` (issues firmware-bound attestation after verifying cold backup + SSH) and `zteplus-tool --cli rollback-stock-tuning` (SSH rescue rollback even if `:9099` is down).

## 3. Site-Failure Diagnosis Tree

Follow this order to isolate root cause with minimal router load:

1. **Baseline health**: Call `router_status` and `router_doctor`. Check `safe_mode`, proxy `mode` (`hybrid`/`tun_only`/`explicit`/`bypass`), core status, RAM/JFFS2 headroom, and `update_pending`.
2. **DNS & Adblock check**:
   - Call `adblock_lookup` for `<domain>` to check adblock hits and `dns.hosts` overrides.
   - Call `dns_logs` (`domain`, optional `client`, `listener: "real"|"smart"`, `errors_only`). Inspect `action`, `rcode`, `upstream`, `cached`, and `answers` (Fake-IP `198.18.x.x` vs poisoned IP vs `NXDOMAIN`/`SERVFAIL`).
3. **Active dual-path probe**: Call `net_probe` with `{target, mode: "both", http_head: true}` to compare `direct` vs `proxy` reachability and `:1054`/`:1055`/stock `:53` resolutions side by side.
4. **Routing & device policy**:
   - Call `proxy_connections` (`host`, `client_ip`, `include_rules: true`) to see exact matched `rule`, `hit_count`, and `chains` (`DIRECT` vs exit node/chain).
   - Call `devices_list` (`query: client_ip`) to verify device `role`, `route`, `adblock_bypass`, and `internet_paused`.
5. **Deep packet / firewall inspection (only if still unclear)**:
   - Call `router_iptables_stats` (`include_conntrack: true`, optional `client_ip`/`port`).
   - Run a short, scoped `net_capture` (`iface: "br0"` or `"tun0"`, `duration_sec: 5..10`, filter by `client_ip`/`port`/`domain_contains`; keep the FFE caveat in mind).
   - Tail `router_logs` (`source: "core"|"daemon"|"alerts"`).

## 4. Network Optimization Workflow

1. **Read current state**: Call `config_export`, plus `dns_status`/`dns_probe`, `proxy_status` (`include_nodes`, `include_rulesets`), or `devices_list` as relevant.
2. **Snapshot & preview before mutating**:
   - Check existing on-router snapshots with `config_backups_list` (5-slot / 512 KiB budget, pinned `baseline` preserved against rotation) or create one via `config_backup` before major experiments.
   - For multi-section or declarative changes, ALWAYS call **`config_push` with `dry_run: true`** (default) first. Inspect `valid`, `changes`, `warnings`, and `validation_errors`.
   - Summarize the diff and confirm with the user for impactful changes (mode switches, bulk rules, device pauses, DNS upstream overhauls).
3. **Apply cleanly**:
   - Execute `config_push` with `dry_run: false` and **`auto_backup: true`** (creates a pre-change safety snapshot on the router automatically; only run when `valid: true`), OR use a targeted write tool:
     - Snapshots: `config_backup` (create / restore / pin / delete on-router snapshots for instant rollback).
     - DNS: `dns_update` (supports `add_hosts`/`remove_hosts`, `clear_cache`).
     - Adblock: `adblock_control` (`whitelist_add` for false positives, `pause`, `apply_bundle`, `refresh_all`).
     - Routing / Nodes: `proxy_sites_update` (`add_proxy`, `add_direct`, `add_route`, `scenes`), `proxy_outlet_set` (`policy`, `select`, `auto`, `probe`, `speedtest`, `chain_set`), `proxy_rulesets_manage`, `proxy_feeds_manage`, `proxy_mode_set`.
     - Devices & Utilities: `device_update` (set consoles/UU to `direct_clean`), `utilities_manage` (SideStore, WOL, IPv6 rules, clock sync).
4. **Stock Router Joint Tuning (Level 3 — only when unlocked)**:
   - Start with zero-risk Level-1 telemetry: `stock_wifi_status`, `stock_hardware_perf`, `stock_csp_inspect`.
   - Always preview Level-3 mutations with `dry_run: true` (default) first and summarize the exact diff/warnings to the user.
   - Apply one transaction at a time (`dry_run: false`). Changes run in RAM with two-stage readiness-aware auto-rollback (Stage 1 waits for radio/DFS UP; Stage 2 counts down for explicit confirmation; never persists to flash before confirm).
   - Verify connectivity, then call `stock_tuning_control(action: "confirm", transaction_id: ...)` (or `cancel` / `rollback_all`). If the router console becomes unreachable, recover via `companion_rollback_stock_tuning` or `zteplus-tool --cli rollback-stock-tuning`.
5. **Re-verify**: Run `net_probe`, `dns_logs`, `proxy_connections`, or `router_doctor` immediately after applying to confirm the fix took effect without regressing DNS or flash/RAM headroom.

## 5. Loon / Clash / Surge / Shadowrocket Rule Migration

Translate client configs to ZTEPlus native primitives rather than importing raw text rule lists:

| Source Directive | ZTEPlus Target | Notes / Limits |
|---|---|---|
| `[Host]` / `hosts` | `dns.hosts` (`dns_update` / `config_push`) | Max 256 LAN overrides; answered on `:1054` and `:1055`. |
| `DOMAIN`, `DOMAIN-SUFFIX` | `proxy_sites_update` (`add_proxy` / `add_direct` / `add_route` / `scenes`) | Use `+.example.com` for subdomains; map Apple/Microsoft/Steam to built-in `scenes`. |
| `RULE-SET`, `rule-providers` | `proxy_rulesets_manage` (`target: "custom"`) | Prefer compact `.mrs` (`domain`/`ipcidr`), max 16 custom sets; check JFFS2 free >= 2.5 MiB. |
| `REJECT` / ad filters | `adblock_control` (`apply_bundle`, `blacklist_add`, `whitelist_add`) | Avoid duplicating built-in adblock bundles. |
| Proxy groups / relays | `proxy_outlet_set` (`policy`, `chain_set`) | Up to 3 ISO region prefs + `strict`; up to 4 dual-hop slots (`ZTEPLUS-R1..R4`). |
| `DOMAIN-KEYWORD`, `PROCESS-NAME`, `USER-AGENT`, MITM, scripts, URL-rewrite | **Unsupported on router** | Drop and explicitly report to the user (suggest `proxy_sites_update` or `.mrs` domain equivalents where possible). |

**Migration procedure**:
1. Export baseline with `config_export` and check existing `proxy_status` (`include_rulesets: true`) and `router_doctor` flash headroom.
2. Build a merged `config_push` payload (`dry_run: true`, `merge: true`) covering mapped `dns.hosts`, `adblock`, `proxy.sites`, `custom_rulesets`, and `devices`.
3. Present the `dry_run` diff + list of dropped unsupported directives to the user.
4. Apply with `config_push` (`dry_run: false`) on confirmation, then verify representative migrated domains using `net_probe` (`mode: "both"`) and `proxy_connections`.

## 6. Common Symptoms -> Fast Checks

| Symptom | First Tools to Run | Typical Fix |
|---|---|---|
| Single site/app fails to load | `adblock_lookup` -> `dns_logs` -> `net_probe` (`mode:"both"`) | False-positive adblock -> `adblock_control` (`whitelist_add`); wrong split -> `proxy_sites_update` (`add_proxy` / `add_direct`). |
| Overseas site resolves to CN/bogus IP | `dns_logs` (`listener:"smart"`) + `dns_status` | Enable `anti_pollution` + overseas DoH/DoT in `dns_update`, then `clear_cache: true`. |
| Slow throughput / high CPU | `traffic_stats` + `router_status` + `proxy_connections` + `proxy_outlet_set` (`probe`) | Avoid heavy AES-GCM ciphers on non-AES-CE A53; check PCDN/upload load or switch exit node. |
| Console NAT strict / UU broken | `devices_list` | Call `device_update` with `role: "direct_clean"` (and `uu_coexist: true` if needed). |
| Site works on HTTP/2, stalls on QUIC | `net_capture` (`port:443, proto:"udp"`) + `dns_status` | Ensure `quic_reject: true` in `dns_update` so browsers fall back to proxied TCP/TLS. |
| Write tool returns `423` or `isError` | `router_status` (`update_pending`) / `tools/list` | Wait for 35s upgrade confirmation (or confirm in Web UI); if read-only mode, ask user to enable write access in Web UI. |
| User asks about upgrading stock ZTE firmware (or already clicked Update in `192.168.5.1`) | `router_status` + `companion_inspect` (if available) | **NEVER recommend `restore full` before stock OTA** (deleting SSH risks lockout if the new firmware closes Telnet). Recommend: export `.zteplus` config -> standard uninstall keeping SSH -> manual upgrade in `192.168.5.1` -> re-inspect & take a fresh `config.bin` backup for the new firmware in `ZTEPlus-Tool` -> reinstall. If the user already clicked Update directly in stock UI, reassure them: `/Plugin` & SSH live on a separate partition (and `init.sh` fails safe to stock internet on crash), Level-3 stock tuning auto-locks on firmware mismatch; ask them to run `ZTEPlus-Tool` inspect + backup for the new firmware and re-check silent-upgrade switches. |

## 7. MCP Tool Quick Reference (38 Router Tools + 6 Companion Tools)

- **Router Level-1 Read (21)**: `router_status`, `router_doctor`, `router_logs`, `router_iptables_stats`, `traffic_stats`, `dns_logs`, `adblock_status`, `adblock_lookup`, `proxy_connections`, `net_capture`, `net_probe`, `dns_status`, `dns_probe`, `proxy_status`, `proxy_core_config`, `devices_list`, `config_export`, `config_backups_list`, `stock_wifi_status`, `stock_hardware_perf`, `stock_csp_inspect`.
- **Router Level-2 Standard Write (11)**: `dns_update`, `adblock_control` (supports presets/slots/bundles/undo/whitelist/blacklist), `proxy_mode_set`, `proxy_outlet_set`, `proxy_sites_update`, `proxy_rulesets_manage`, `proxy_feeds_manage`, `device_update`, `utilities_manage`, `config_backup` (on-router snapshots with pinned `baseline` & hot restore), `config_push` (`dry_run: true` by default, supports `auto_backup: true`).
- **Router Level-3 Stock System Tuning (6, default locked)**: `stock_runtime_tune`, `stock_wifi_tune`, `stock_dhcp_leases`, `stock_port_forward`, `stock_system_prefs`, `stock_tuning_control`.
- **Companion Local (6, via `zteplus-tool mcp`)**: `companion_backups_list`, `companion_inspect`, `companion_backup_stock`, `companion_install`, `companion_restore_stock`, `companion_rollback_stock_tuning`.
- **Resources / Prompts**: `zteplus://status`, `zteplus://config`, `zteplus://guide`; prompts `diagnose-site`, `optimize-network`, `migrate-rules`.

