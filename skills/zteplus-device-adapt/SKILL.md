---
name: zteplus-device-adapt
description: Guide step-by-step adaptation of a new ZTE stock-firmware router model for ZTEPlus-Tool (Tier 1) and full ZTEPlus (Tier 2), from sanitized hardware probing and triage to isolated DeviceProfile/hwprofile changes, offline synthetic tests, and live verification.
---

# ZTEPlus New-Device Adaptation Workflow

Use this skill when a user wants to adapt another ZTE stock-firmware router to **ZTEPlus 工具箱（`ZTEPlus-Tool`）** (Tier 1) or the full **ZTEPlus** control plane (Tier 2).

> **Mandatory baseline**: Always obey [`AGENTS.md`](../../AGENTS.md) red lines — zero flashing, `/Plugin ≥ 2.5 MiB` free floor, zero third-party deps in `src/zteplus/go.mod`, 100% offline automated tests, no BE5100 regressions, and **never** commit or request real `config.bin`, raw XML, firmware images, passwords, SSH private keys, real MACs, or device SNs.

---

## Mode Selection: Community Contributor vs. Maintainer Deep-Bench Mode

Choose the operating depth based on who is running the adaptation:

| Mode | When to use | What runs automatically | Optional / Advice |
| :--- | :--- | :--- | :--- |
| **Community Contributor Mode (default)** | External contributors or first-time Tier 1/2 PRs | Read-only hardware triage (Step 2) → minimal `DeviceProfile` / `hwprofile` changes → offline CI tests → live closure checklist | Local firmware archiving (`tools/fw_archive_audit.py`) and pure-`tmpfs` stress benchmarking are **optional suggestions** only (not required to merge a Tier 1/2 PR). |
| **Maintainer / Full-Auto Bench Mode** | Core maintainer running full automated bench adaptation / deep profiling on a connected lab router | Everything above **plus**: automatic read-only firmware pull (`tools/fw_archive_audit.py pull`) into local `.gitignore`d `work/<board>/fw-<ver>/` **with automatic offline reverse-engineering audit** (`reverse-summary.md`), pure-`tmpfs` hardware stress baseline, pause for official stock OTA check, and automatic `pull` + `diff` cross-firmware reverse diff if updated. | Always keep `work/` strictly local and uncommitted; publish only sanitized structural facts to `docs/devices/<BOARD>.md`. |

---

## Industrialized 7-Phase Maintainer Bench Pipeline

> **Scope**: **Maintainer / Full-Auto Bench Mode only** (reflects lessons learned across 12 ZTE models — including wired-only `ZXSLC SR1010` with USB 3.0, ARM64 no-`/Plugin` `ZXSLC SR6110` & `ZXSLC SR6211` (shared `E3630V10a` baseboard), and 128 MiB `tier1_config` `ZXSLC SR6001_T` / `ZXHN E2631_T`). **Community Contributor PRs stay lightweight** — contributors only need Steps 1–6 (read-only triage, minimal `DeviceProfile`/`hwprofile` edits, offline CI, and the standard Tier 1/2 live checklist).

| Phase | Stage & Safety Gate | Checklist & Key Commands |
| :--- | :--- | :--- |
| **Phase 0** | **Offline Cold Backup & Key Discovery** *(WAN unplugged)* | Assert stock Web `ModelName` / `WEBTitle` before any write → export virgin `config.bin` into local `.gitignore`d `work/<BOARD>/` → verify Type-4 key & `byte_identical=true` → inspect sanitized CSP tables (`TelnetCfg`, `PortControl`, `PluginInfo`, `QDCfg`, `CloudServer`/`TimeUpgrade`/`Upgrade`, `WLANBase.VirtualCard`, `USBFuncCfg`/`SambaCfg`). |
| **Phase 1** | **Read-Only Hardware & Kernel Probe** | Unlock temporary LAN Telnet → run BusyBox-v1.17-safe read-only probe: `boardtype`, `cpuinfo`, `meminfo`, `mtd` + `bad_blocks`, `df -Pk`, `mounts`, `ethernetmac`, `portinfo`, `ffeinfo`, `iptables`/`ip6tables`, `cgroups`, `ld-linux`, `/sys/class/ieee80211`, `/sys/bus/usb/devices`, `/lxc/nativeC.conf`. |
| **Phase 2** | **Tier 1 SSH Closure** | Run `workflow.SetupSSH` (lock silent upgrades + close Telnet) → **cold reboot** → prove key-based SSH survives (`HostKey` unchanged) & verify `:23` is actually closed on the router via `netstat -ltn` (essential behind a port-forwarding relay). |
| **Phase 3** | **Factory Firmware Archive & Offline Reverse Audit** | Run `python3 tools/fw_archive_audit.py pull` (pass `--port <SSH_PORT>` when behind a relay) into `.gitignore`d `work/<BOARD>/fw-<VER>/` with strict `/Plugin` `0 B` write verification and automatic `reverse-summary.md` generation. |
| **Phase 4** | **Tier 2 Feature Matrix & Cold Reboot** | Install `zteplus.xz` → verify `/api/v1/system/info`, CPU0 unlock (`0-1`), `/Plugin >= 2.5 MiB`, `bad_blocks=0`; run the wired-only vs Wi-Fi check, Level-3 3-table rollback, `.rpkg` smoke test + cold reboot, and USB external storage live check (details below). |
| **Phase 5** | **Standardized Pure-`tmpfs` Stress Baseline (`cmd/hwbench`)** | Cross-compile `src/zteplus/cmd/hwbench`, upload to router `/tmp`, run DNS/HTTP/SPI-NAND read-only stress baseline, confirm `df -Pk /Plugin` `0 B` delta before/after, then delete `/tmp/hwbench` (exact commands below). |
| **Phase 6** | **Official Cloud OTA Check** *(plug WAN ONLY here)* | Keep persistent SSH intact → query `vue_cloudupload_data` → if newer firmware exists, upgrade and run `fw_archive_audit.py pull` + `diff`, then re-verify A/B slot persistence (`/Plugin`, SSH, `:9099`, upgrade locks) and Type-4 round-trip. |
| **Phase 7** | **Two-Tier Zero-Residue Restore Closure** | Unplug WAN → run `RestoreStandard` (confirm SSH survives and all `ZTEPLUS_*` chains & `/Plugin/zteplus` are removed) → run `RestoreFull` + upload virgin `config.bin` + **cold reboot** → confirm stock Web recovers cleanly and SSH / Telnet / `:9099` are closed. |

### Phase 4 & Phase 5 Execution Notes (Maintainer Bench)

- **Phase 4 · Wired-only vs. Wi-Fi guard**: If `WLANBase` rows carry `VirtualCard="1"` and `/sys/class/ieee80211` is empty (e.g. `ZXSLC SR1010`), verify `stock_wifi_status` reports `virtual: true` and `stock_wifi_tune` (`dry_run: true` and `false`) fails closed with `unsupported_on_device`.
- **Phase 4 · Level-3 3-table rollback**: Exercise safe micro-writes on `LEDCfg`, `DHCP4sStaticAddr`, and `NatPtMapping` (plus port-22 redline rejection) with immediate `/api/v1/ai/stock-tuning/cancel` rollback, then disable AI MCP and revoke the token.
- **Phase 4 · `.rpkg` plugin smoke test**: Install official `zteplus-box` plus a lightweight plugin (or minimal inline script), verify start/stop and **cold-reboot** persistence, then clean up cleanly.
- **Phase 4 · USB external storage live check** *(when `/api/v1/system/info` reports `hardware.usb.present == true` and a test USB drive is attached)*:
  1. Read-only inspect `/proc/mounts` (**never** format the drive and **never** `umount` stock firmware mounts);
  2. Query `GET /api/v1/rpkg/usb` → bind the volume (`POST /api/v1/rpkg/usb/bind`, creating `.zteplus/volume-id`);
  3. Install & start a test plugin with `storage=usb` → **cold reboot** and verify automatic volume reattach & plugin recovery;
  4. Run safe `EjectUSB` (`POST /api/v1/rpkg/usb/eject`), unbind (`POST /api/v1/rpkg/usb/unbind`), and remove the test `.zteplus/` directory before unplugging.
- **Phase 5 · Pure-`tmpfs` `cmd/hwbench` baseline** (zero `/Plugin` writes):
  ```bash
  # Build on host (from src/zteplus)
  (cd src/zteplus && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o /tmp/hwbench ./cmd/hwbench)
  # Copy to router /tmp (tmpfs), record df -Pk /Plugin before & after, run benchmark, then remove /tmp/hwbench
  # Router side:
  df -Pk /Plugin
  /tmp/hwbench -dns 127.0.0.1:1054 -http http://127.0.0.1:9099/api/v1/auth/state
  # Plus read-only SPI-NAND sequential read check (e.g. dd if=/dev/mtdblock<N> of=/dev/null bs=1M count=8)
  df -Pk /Plugin   # MUST show 0 B delta
  rm -f /tmp/hwbench
  ```

---

## Step 1: Read Reference Files First

Before touching any file, read:
1. `docs/DEVICE-ADAPTATION.md` — Tier 1 / Tier 2 criteria and BusyBox-safe read-only probe commands.
2. `docs/devices/README.md`, `docs/devices/CASE-STUDY-SR7410.md`, `docs/devices/SR7420.md`, `docs/devices/SR7310.md`, `docs/devices/SR7110.md`, `docs/devices/SR7011.md`, `docs/devices/SR1010.md`, `docs/devices/SR6110.md`, `docs/devices/E2631.md`, `docs/devices/SR6001T.md`, and `docs/devices/E2631T.md` — Real-world multi-model adaptation references across 11 ZTE models: MTK Wi-Fi 7 (`BE5100`, `BE5100 Pro+` `SR7110` / `E3710P`, `BE6800 Pro+` `SR7310` shared-key siblings, and `BE3600 Pro` `SR7011` 256M Compact Direct-ELF + `QDCfg`), Qualcomm Wi-Fi 7 (`BE7200 Pro+` `SR7410` and `BE7200 Max` `SR7420`), wired-only 5×2.5G + USB 3.0 (`星云 MAX` `ZXSLC SR1010`, 40 MiB `/Plugin`, `WLANBase.VirtualCard=1` EasyMesh virtual radio guard), 256 MiB Wi-Fi 6 routers without `/Plugin` (`AX3000 Pro+` `ZXSLC SR6110` 64-bit `ZTEPlus-Lite ARM64 Beta`, and `AX3000` `ZXHN E2631` / `E1630` 32-bit soft-float `ZTEPlus-Lite Beta`), and the canonical `tier1_config` boundary references (`巡天青春版 AX1500` `ZXSLC SR6001_T` / `SR6001T` — 128 MiB RAM, 4 MiB `/Plugin`, no plugin autostart daemon, and non-root `uid=500` Telnet with unwritable `/dev/null`; plus `巡天 AX3000T` `ZXHN E2631_T` / `E2631T` — 128 MiB RAM, 4 MiB `/Plugin`, `mt7916`, no `owdplugind` autostart daemon, and `uid=0(root)` Telnet supporting zero-reboot instant close).
3. `companion/core/ztecfg/profile.go` & `keys.go` — Registered `DeviceProfile` entries (`be5100`, `sr7410`, `sr7310`, `sr7110`, `sr7011`, `e2631`, `sr7420`, `sr1010`, `sr6110`, `sr6001t`, `e2631t`), `Aliases`, `NoPluginPlatform`, `LitePlatform`, `StaticDropbearARM64`, `AutostartMode`, `UsesQDUUAutostart()`, boundary-aware longest-token matching, `AcceptsKey`, and key discovery order; plus `companion/core/workflow/device.go` (`ResolveContainerProfile`) for shared-key sibling isolation via XML `DevInfo` (`ModelName` / `ProductClass` / `HostName`).
4. `src/zteplus/internal/hwprofile/hwprofile.go` — Only if Tier 2 needs hardware-tier or board overrides.

---

## Cross-Vendor Platform Adapter Layer (`v2.1`: `src/zteplus/internal/platform`)

For non-ZTE Linux/OpenWrt targets or downstream brand forks, ZTEPlus v2.1 provides a zero-overhead `Adapter` registry in `src/zteplus/internal/platform` so vendor conditionals do not spread across core packages:

- **Registry & priority**: `platform.Register(priority, factory)` (`PriorityZTE = 100`, `PriorityGeneric = 10`), `platform.Resolve(ctx, fs)` (highest-priority matching `Detect()` wins, falling back to `ZTEAdapter` on non-Linux dev hosts), `platform.ResolveByName(name)`, and `platform.RegisteredNames()`.
- **Built-in adapters**:
  - `ZTEAdapter` (`zte.go`): `Name() == "zte"`, `SupportsStockTuning() == true`, `DefaultDataDir() == "/Plugin/zteplus"`, `DefaultLANBridge() == "br0"`, detects `/proc/capability/boardtype`.
  - `GenericAdapter` (`generic.go`): `Name() == "generic"`, `SupportsStockTuning() == false`, `DefaultDataDir() == "/data/zteplus"`, `DefaultLANBridge() == "br-lan"`, detects `/etc/openwrt_release`, `/etc/os-release`, or `/proc/version`, and counts non-root-hub USB devices in `/sys/bus/usb/devices` when `/proc/capability/portinfo` is absent.
- **Downstream vendor fork pattern**: Implement `platform.Adapter` in a single new file inside `src/zteplus/internal/platform/` and call `Register(priority, ...)` in `init()` (choose priority between `PriorityGeneric` and `PriorityZTE`, or higher if matching a vendor-specific procfs marker).
- **Vendor-neutral capability probing**:
  - Plugins and UI read the active bridge via `RPKG_LAN_BRIDGE` / `GET /api/v1/rpkg-sdk/context` (`lan_bridge`, `vendor`, `hw_tier`, `usb_present`, `usb_connected`) rather than hardcoding `br0`.
  - `StockTuningSupported()` drives `features.stock_tuning` in `/api/v1/system/info` and cleanly locks/disables all 6 Level-3 `stock_tuning` MCP tools on non-ZTE adapters (while DNS, adblock, devices, and `.rpkg` plugins stay fully functional).

---

## Step 1.5: Offline-First Bench Rule (Mandatory for New Bench Routers)

When adapting a brand-new or factory-reset router on a local bench:
1. **Run the entire initial adaptation completely offline first (WAN unplugged, LAN connected only to the bench host)**:
   - Complete out-of-the-box wizard (if `IsAutoShowWizard=1`), export & round-trip verify the virgin stock `config.bin`, enable temporary LAN Telnet, run full read-only hardware/kernel/MTD probing, stream the local read-only firmware archive (`work/<board>/fw-<ver>/`), and complete offline adaptation + local live Tier 1 / Tier 2 verification — **all before ever plugging WAN into an upstream network**.
   - **Optional (double-NAT lab bench ONLY — skip for normal standalone/primary routers)**: ONLY if the test router will be cascaded behind an existing upstream ZTE main router that already uses `192.168.5.1`, move the bench router to a non-overlapping LAN subnet (e.g. `192.168.6.1`) and disable EasyMesh (`MultiAPCfg.Enable=0`) to avoid subnet collision or EasyMesh auto-pairing (`Mode=Slave`). Normal community contributors adapting their own router do **not** need to change LAN IP or touch EasyMesh.
   - **Why offline first**: Keeping WAN unplugged prevents stock cloud silent upgrades from mutating the factory firmware before the virgin backup is secured (and on cascaded ZTE benches, prevents EasyMesh auto-pairing).
   - **Same-subnet safety (double-NAT bench only)**: While a fresh ZTE router is still on default `192.168.5.1` on a secondary NIC (e.g. USB Ethernet `en7`), ALWAYS bind sockets strictly to that interface (`IP_BOUND_IF`) and assert the stock Web `ModelName` / `WEBTitle` before any HTTP write so a home main router on `192.168.5.1` can never be touched.
2. **Plug WAN ONLY at the very end (Step 7)** solely to run the official stock cloud OTA check (`vue_cloudupload_data`) and any post-OTA cross-firmware verification; on cascaded ZTE benches, unplug WAN again before running final factory stock restore so EasyMesh cannot re-pair on reboot.
3. **Relayed bench tip (when the test PC has no Ethernet port)**:
   - When connecting through a TCP relay (`netsh interface portproxy` or SSH port forward), always verify `:23` closure **directly on the router** via `netstat -ltn` — a local TCP relay accepts the client `SYN` before the upstream router refuses it, causing false-positive open-port readings from the host.
   - Pass `--port <RELAY_SSH_PORT>` to `python3 tools/fw_archive_audit.py pull` (and keep forwarded targets pinned strictly to the lab router).

---

## Step 2: Confirm Target Tier & Collect Sanitized Facts

Ask the user to confirm:
- **Tier 1 (recommended first PR)**: On `/Plugin` devices, this is the first live verification stage of a `full` profile (stock `config.bin` backup + round-trip check, Telnet toggle, persistent public-key SSH, silent-upgrade lock, and factory stock restore). On resource-constrained or non-root-Telnet platforms lacking plugin autostart (canonical `tier1_config` example: `巡天青春版 AX1500` `ZXSLC SR6001_T` / `sr6001t` — `128 MiB` RAM, `4 MiB` `/Plugin`, no plugin autostart daemon, non-root `uid=500` Telnet with unwritable `/dev/null`), Tier 1 stops cleanly at `tier1_config` (`config.bin` backup/round-trip, LAN Telnet toggle via `config.bin`, and factory restore; `SetupSSH` / `InstallZTEPlus` fail closed).
- **`ZTEPlus-Lite (Beta)` (`lite_beta`)**: For `256 MiB` routers without `/Plugin` / `PluginInfo` (covering both 32-bit soft-float `ZXHN E2631` and 64-bit ARM64 `ZXSLC SR6110`), adding isolated `/status/zteplus-lite` static Dropbear SSH (`arm5`/`arm64`), lightweight `:9099` panel (encrypted DoT/DoH DNS, privacy/malicious/tracking domain filtering, `/proc` WAN traffic/FFE telemetry, per-device `ZTEPLUS_PAUSED` pause, Hosts, WOL, stock UU pause), and single-slot `.rpkg` support (no AI MCP, stock Wi-Fi/FFE tuning, or `cgroups` hard isolation).
- **Tier 2 (full suite)**: Everything in Tier 1 + `:9099` Web Console, encrypted DNS (DoT/DoH), privacy/malicious/tracking domain filtering, utilities, `.rpkg` plugins (Beta), and AI MCP.

Have the user run the BusyBox-safe read-only commands in `docs/DEVICE-ADAPTATION.md` §2 (note: older ZTE Qualcomm BusyBox v1.17 lacks `head`, `tail`, and `sed -E` — use `sed -n '1,20p'` instead). **Explicitly remind the user to redact SN, MAC, public IP, PPPoE username/password, and Wi-Fi passwords before pasting, and never send raw `config.bin`.**

**Never guess**:
- Type-4 container Key / IV
- Telnet / PortControl / silent-upgrade table names
- Minimum verified firmware string

Every value must come from public community-verified references or live verification on the user's device.

---

## Step 3: Triage Effort Using the 3-Layer Multi-Device Architecture

Classify the target router before writing code — most CSP-family ZTE routers fall into Level A:

| Level | When it applies | Typical code surface |
| :--- | :--- | :--- |
| **Level A · Profile-only (smallest)** | Same ARM64 ZTE CSP family, standard `/Plugin` + `PluginInfo`, standard `TelnetCfg`/`PortControl`, `iw` or Qualcomm `wlanconfig` already supported | Append 1 `DeviceProfile` in `companion/core/ztecfg/profile.go` + required updates to `tools/zte_cfg.py` and `docs/devices/profiles-contract.json` + synthetic tests + `docs/COMPATIBILITY.md` |
| **Level B · Hardware tier / quirks** | Different RAM/flash tier, custom `boardtype` quirks, different tmpfs budget, or minor `PluginInfo` / upgrade-table differences | Level A + board entry / detection rule in `src/zteplus/internal/hwprofile/hwprofile.go` (driven by runtime probe or `DeviceProfile` fields, never breaking `be5100`) |
| **Level C · New runtime adapter / Tier-1 config-only boundary** | New Wi-Fi CLI stack, new firewall / NAT table schema, or resource-/permission-bounded legacy platform (canonical `tier1_config` example: `ZXSLC SR6001_T` / `SR6001T` / `sr6001t` — `128 MiB` RAM, `4 MiB` `/Plugin` with `~3.60 MiB` free, no plugin autostart daemon, non-root `uid=500` Telnet with unwritable `/dev/null`) | Level B + isolated adapter behind existing interfaces; OR if hardware cannot satisfy `/Plugin` headroom, RAM, autostart, or root SSH boundaries, register a `NoPluginPlatform: true` (`tier1_config`, `AutostartMode: none`) `DeviceProfile` with explicit fail-closed guards on `SetupSSH` / `InstallZTEPlus` and direct Web `config.bin` Telnet-disable & restore support, and document the empirical boundary in `docs/devices/<BOARD>.md` |

---

## Step 4: Implement Minimal, Isolated Changes

1. **Register `DeviceProfile` & Complete `ZTEPlus-Tool` (`companion/`) Parity**:
   - Append to `defaultProfiles` in `companion/core/ztecfg/profile.go` (**keep `be5100` first**). If `/proc/capability/boardtype` uses an internal hardware code (such as `E3710P` on `ZXSLC SR7110`), declare `Aliases: []string{"SR7110"}` so both board codes and model codes match cleanly without shorter sibling prefixes (`BE5100`) shadowing longer ones (`BE5100 Pro+`). If the new model shares a Type-4 container key with existing profiles (like `be5100`, `sr7310`, and `sr7110` sharing `SR7110Key80718010`), verify `DeviceProfile.AcceptsKey`, `workflow.ResolveContainerProfile` (XML `DevInfo` `ModelName` / `ProductClass` / `HostName` priority), and `tools/zte_cfg.py` (`profile_hint_from_xml`) isolate all siblings cleanly.
   - **Required for every profile PR** — update `tools/zte_cfg.py` and `docs/devices/profiles-contract.json` together. CI runs `tools/test_profile_contract.py` to check all registered IDs, boards, aliases, minimum firmware versions, tiers and autostart modes against Go. Keep keys and IVs out of the public JSON.
   - **Check every `ZTEPlus-Tool` (`companion/`) surface** (shared across Windows / macOS / Linux / Android):
     - `companion/core/localui/ui/index.html`: add `<option value="<id>">` to the single profile select (`#gateProfile`) and keep the static `<option value="auto">` fallback text aligned;
     - `companion/core/localui/ui/app.js`: dynamic `"auto"` dropdown label uses the returned `profiles` list — keep its empty-fallback text in sync;
     - `companion/scripts/package-macos-app.sh` & `companion/README.md`: list the newly verified model in supported routers;
     - `companion/core/localui/backups_test.go` & `companion/cmd/zteplus-tool/cli_test.go`: assert the new `<option>` and `--cli profiles` presence (Android WebView embeds `localui` + `core` directly and inherits all updates automatically).
   - **Check router-side model display**: if `/proc/capability/boardtype` differs from `SR7100`, add the mapping in `src/zteplus/internal/app/app.go` (`displayModelName`) and `src/zteplus/internal/server/server.go` (`firmware_baseline` guard) + `hwprofile_test.go`.
2. **Preserve all safety gates**: Never bypass backup-before-write (`ErrBackupRequired`), `byte_identical` round-trip verification, SSH-before-closing-Telnet, `/Plugin ≥ 2.5 MiB`, or stock `uu`/`wanchen` protection.
3. **Add synthetic offline unit tests**:
   - In `companion/core/ztecfg/` (and `companion/core/workflow/` / `localui/` when sharing a Type-4 key): test `ProfileByID`, `ProfileByBoardOrModel`, `AcceptsKey`, `FirmwareSupported`, `ResolveContainerProfile`, and `Encode → Decode → EnableLANTelnet` round-trip using a minimal fake XML snippet (never real router exports).
   - Extend `tools/test_zte_cfg.py` for every profile. Add offline tests for any changes in `hwprofile`, `wifi` or `stocktune`.
4. **Update docs honestly**:
   - Add the model to `docs/COMPATIBILITY.md` (mark as `🟡 待真机验收` until the user completes Step 6; only mark `✅ 真机验证` in `README.md` after live closure).

---

## Step 5: Run Offline CI Gate

Run every check matching modified areas before handing off for live testing:

```bash
(cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
(cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...)
REQUIRE_RPKG_INTEROP=1 python3 -m unittest discover -s tools -v
```

*(On macOS where `/var` symlinks to `/private/var`, prefix `companion` tests with `TMPDIR="$(python3 -c 'import os; print(os.path.realpath(os.environ.get("TMPDIR","/tmp")))')"` if `localui` path assertions fail.)*

---

## Step 6: Deliver Live Hardware Closure Checklist & Pure-`tmpfs` Stress Baseline

AI cannot substitute for real-router verification. Hand the user the exact checklist from `docs/DEVICE-ADAPTATION.md` §4 (or run it directly when connected to a dedicated bench router):
- **Tier 1**: Cold backup + `byte_identical` → enable temp Telnet → install persistent key SSH & close Telnet → **reboot router and verify SSH survives** → run factory stock restore at least once and confirm stock Web / Wi-Fi / WAN recover cleanly.
- **`ZTEPlus-Lite (Beta)` (`lite_beta`)**: Cold backup + `byte_identical` (confirm `/Plugin` install is blocked) → deploy static ARMv5/ARM64 Dropbear SSH & `/owdptsplugin/bin/owdpts` hook → install `zteplus-lite-arm5.xz` or `zteplus-lite-arm64.xz` (`/status ≥ 2.50 MiB` free) → verify DoT/DoH DNS, domain filtering, `/proc` traffic, `ZTEPLUS_PAUSED`, `:9099` panel, and **cold-reboot auto-start** → verify `ZTEPlus-Tool` plugin rescue SSH connectivity → *(optional)* single-slot `.rpkg` plugin smoke check (minimal script or matching-arch package + cold reboot + rescue disable/remove) → run `standard` / `full` zero-residue restore.
- **Tier 2**: Install ZTEPlus → verify `:9099`, `/Plugin ≥ 2.5 MiB`, encrypted DNS & privacy/malicious/tracking domain filtering, stock Wi-Fi & FFE direct path → **reboot router and verify auto-start** → verify `ZTEPlus-Tool` plugin rescue SSH connectivity → *(optional)* `.rpkg` plugin smoke check (an official marketplace plugin or inline shell script + cold reboot + rescue disable/remove) → run standard uninstall cleanly with no network drop.
- **Zero-Flash-Wear Hardware Stress Baseline** (**required in Maintainer / Full-Auto Bench Mode; optional suggestion for Community Contributors**):
  - Run strictly in RAM (`/tmp` or `/var/run/zteplus` `tmpfs`, verifying `/Plugin` `df -Pk` used/free bytes remain **0 B delta** before and after, MTD `bad_blocks=0`, FFE `overflow_cnt=0`), prefer the standardized `src/zteplus/cmd/hwbench` binary (see **Phase 5** above), and clean up all temporary `/tmp` / cgroup artifacts afterward:
    1. **Hardware baseline**: L1/L2/DRAM bandwidth, SPI-NAND sequential read-only throughput (`/dev/mtdblock*`), Go TLS 1.2 ChaCha20 vs AES-GCM (1T/2T), wired/Wi-Fi slow-path TCP (`CPU0` vs `CPU1`), SoC/Wi-Fi idle-to-peak temperature;
    2. **Go control plane & domain-filter ceiling**: Production `dnsguard` rule sweep around the tier's `AdblockMaxRules` / `GOMEMLIMIT` (load, hot-reload, RSS, lookup P50/P99, `gc_max`), plus live `:1054` (`:1055` on Lite) DNS QPS and `:9099` HTTP API QPS with FD/RSS leak check;
    3. **Level-3 stock tuning micro-write/rollback**: Safe reversible write + immediate `cancel` rollback on `LEDCfg`, `DHCP4sStaticAddr`, and `NatPtMapping` (plus port-22 redline rejection), then disable AI MCP / write switches;
    4. Archive all sanitized empirical findings in `docs/devices/<BOARD>.md` §4.
- Remind the user to check the PR checklist in `.github/PULL_REQUEST_TEMPLATE.md` and re-verify privacy redaction before opening the PR.

---

## Step 7: Local Firmware Archival & Offline Reverse-Engineering Audit, Then Official Stock OTA Check

> **Audience split**:
> - **Maintainer / Full-Auto Bench Mode**: Run this step **automatically** right after persistent SSH is ready (and BEFORE any stock OTA upgrade), so every newly adapted model leaves behind a verified local firmware baseline and sanitized reverse-engineering summary.
> - **Community Contributor Mode**: Present this as a **strictly optional suggestion** (useful if an unknown model has undocumented CSP tables or container keys, or when verifying an official firmware upgrade; never required for standard Tier 1/2 PRs, and **never** commit `work/` or raw firmware images to Git).

1. **Automatically pull & offline-audit the factory baseline firmware (`work/<board>/fw-<ver>/`, read-only, zero router writes)**:
   - Run the zero-dependency developer helper:
     ```bash
     python3 tools/fw_archive_audit.py pull \
       --host <ROUTER_IP> --port <SSH_PORT> --ssh-user <SSH_USER> --ssh-key <KEY_PATH>
     ```
     *(Omit `--port` when connecting directly on default port `22`; set `--port` when behind a TCP relay.)*
     If board detection fails, specify `--board` or a new or empty `--out-dir`. The tool streams the detected bootloader, the active kernel/rootfs MTD slot (skipped with a warning if ambiguous), and read-only rootfs directories (`etc`, `kmodule`, `lxc`, `sbin`, `root`, `bin`, `home`, `lib`, `usr`, `linuxrc`) directly to `.gitignore`d `work/<board>/fw-<ver>/` with a strict `/Plugin` `0 B` write guard, writes `SHA256SUMS` + sanitized `metadata.json`, and **automatically runs an offline reverse-engineering audit** (`reverse-summary.md` & `reverse-summary.json`) covering:
     - Key ELF binaries (`pluginmgr`, `lxcmgr`, `cspd`, `custom_webd`, `telnetd`, `dropbear`, `busybox`, `iptables`/`ip6tables`, `iw`/`wlanconfig`/`apstats`, `sendcmd`, `upgradetest`) — arch, bits, static/dynamic linkage, BusyBox version;
     - Kernel modules (`.ko`) grouped by Wi-Fi chipset, hardware acceleration (`FFE`/`HWNAT`/`PPE`/`NPU`), and Netfilter (`xt_TPROXY`/`xt_REDIRECT`/`xt_FULLCONENAT`/`ip6t_*`);
     - Persistence/LXC/init startup hooks and sanitized CSP/Web/FOTA structural markers (`TelnetCfg`, `PortControl`, `AutoUpgrade`, `NatPtMapping`, `EasyMesh`, `e_exceed_max_user_preempt`, masked Type-4 key-family hints — pass `--show-key-hints` locally only when reverse-engineering a brand-new board).
   - Keep persistent SSH intact before OTA (**never** run `restore --tier full` before an official stock upgrade, in case the new firmware closes Telnet).
2. **Only AFTER the offline baseline adaptation & firmware archive are complete, plug WAN to check official stock OTA**:
   - **Optional cascaded-bench guard (skip on normal standalone/primary routers)**: ONLY when cascading the test router's WAN behind another ZTE main router on `192.168.5.1`, ensure the test router uses a non-overlapping LAN subnet (e.g. `192.168.6.1`) with **stock EasyMesh disabled** — otherwise ZTE EasyMesh may auto-pair as Slave or `cspd` `dhcp4c` can stall in `INIT`. On cascaded benches, also unplug WAN again before importing a virgin stock `config.bin` so the router boots cleanly into standalone `Master` mode.
   - **Upstream test-IP note**: Ensure the upstream gateway can reach ZTE's cloud OTA endpoint directly before running `vue_cloudupload_data`; ZTEPlus's SSRF guard intentionally rejects RFC 2544 benchmark addresses (`198.18.0.0/15`).
3. **Check for official stock firmware updates directly (or let the user check)** (locking the 4 silent-upgrade switches does **not** block manual update checks):
   - **Maintainer / Full-Auto Bench Mode**: Once WAN is online (`nbif0`/`eth0` has a default route and reaches upstream), query the stock Web UI's cloud OTA endpoint directly instead of relying on manual clicks: log in via `login_token_json` → `POST login_entry` → `GET /?_type=hiddenData&_tag=vue_userif_data` while **tracking the rotating `x_xsrf_token` HTTP response header** into `_sessionTOKEN`, then `POST /?_type=vueData&_tag=vue_cloudupload_data` with `IF_ACTION=REFRESH&ReqCode=1` and poll `IF_ACTION=GET&DataHasBeenGot=1` until `Ret != -2` to read authoritative `Ret`, `HaveNewVer`, and `LatestVer` directly from ZTE's cloud server. Record the result in `docs/devices/<BOARD>.md`.
   - **Community Contributor Mode**: Ask the user to check for updates in the stock admin UI (`http://<router-ip>/`).
4. **If the user upgrades to a newer official firmware**, continue automatically with cross-firmware reverse diff & re-verification (mirroring the SR7410 `7B4 → 8B4` check):
   - Pull & offline-audit the upgraded firmware (`python3 tools/fw_archive_audit.py pull ...`) into `work/<board>/fw-<new_ver>/`;
   - Run `python3 tools/fw_archive_audit.py diff work/<board>/fw-<old_ver> work/<board>/fw-<new_ver>` to list every added/removed/changed binary, `.ko` module, LXC config, and init script;
   - Verify whether A/B slot switch preserved `/Plugin`, `PluginInfo` auto-start (SSH + ZTEPlus `:9099`), and the 4 locked silent-upgrade switches;
   - Re-verify Type-4 key/IV & cold-backup round-trip (`byte_identical`) on the new firmware;
   - Update `docs/devices/<BOARD>.md`, `docs/devices/README.md`, `docs/COMPATIBILITY.md`, and `README.md` with the sanitized findings and verified firmware range.
