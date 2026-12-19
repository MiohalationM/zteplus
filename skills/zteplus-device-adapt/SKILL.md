---
name: zteplus-device-adapt
description: Guide step-by-step adaptation of a new ZTE stock-firmware router model for ZTEPlus-Tool (Tier 1) and full ZTEPlus (Tier 2), from sanitized hardware probing and triage to isolated DeviceProfile/hwprofile changes, offline synthetic tests, and live verification.
---

# ZTEPlus New-Device Adaptation Workflow

Use this skill when a user wants to adapt another ZTE stock-firmware router to **ZTEPlus 工具箱（`ZTEPlus-Tool`）** (Tier 1) or the full **ZTEPlus** control plane (Tier 2).

> **Mandatory baseline**: Always obey [`AGENTS.md`](../../AGENTS.md) red lines — zero flashing, `/Plugin ≥ 2.5 MiB` free floor, zero third-party deps in `src/zteplus/go.mod`, 100% offline automated tests, no BE5100 regressions, and **never** commit or request real `config.bin`, raw XML, passwords, SSH private keys, real MACs, or device SNs.

---

## Step 1: Read Reference Files First

Before touching any file, read:
1. `docs/DEVICE-ADAPTATION.md` — Tier 1 / Tier 2 criteria and BusyBox-safe read-only probe commands.
2. `docs/CASE-STUDY-SR7410.md` — Real-world dual-phase MTK → Qualcomm (`BE7200 Pro+`) adaptation reference.
3. `companion/core/ztecfg/profile.go` & `keys.go` — Registered `DeviceProfile` entries and key discovery order.
4. `src/zteplus/internal/hwprofile/hwprofile.go` — Only if Tier 2 needs hardware-tier or board overrides.

---

## Step 2: Confirm Target Tier & Collect Sanitized Facts

Ask the user to confirm:
- **Tier 1 (recommended first PR)**: `ZTEPlus-Tool` stock `config.bin` backup + round-trip check, Telnet toggle, persistent public-key SSH, silent-upgrade lock, and factory stock restore.
- **Tier 2 (full suite)**: Everything in Tier 1 + `:9099` Web Console, DNS/Adblock, split routing, utilities, and AI MCP.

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
| **Level A · Profile-only (smallest)** | Same ARM64 ZTE CSP family, standard `/Plugin` + `PluginInfo`, standard `TelnetCfg`/`PortControl`, `iw` or Qualcomm `wlanconfig` already supported | Append 1 `DeviceProfile` in `companion/core/ztecfg/profile.go` (+ `tools/zte_cfg.py` if CLI parity wanted) + synthetic tests + `docs/COMPATIBILITY.md` |
| **Level B · Hardware tier / quirks** | Different RAM/flash tier, custom `boardtype` quirks, different tmpfs budget, or minor `PluginInfo` / upgrade-table differences | Level A + board entry / detection rule in `src/zteplus/internal/hwprofile/hwprofile.go` (driven by runtime probe or `DeviceProfile` fields, never breaking `be5100`) |
| **Level C · New runtime adapter** | New Wi-Fi CLI stack, new firewall / NAT table schema, or non-ARM64 CPU architecture | Level B + isolated adapter behind existing interfaces (`src/zteplus/internal/wifi/`, `src/zteplus/internal/stocktune/`, or build matrix); keep Tier 1 in its own small PR first |

---

## Step 4: Implement Minimal, Isolated Changes

1. **Register `DeviceProfile`**: Append to `defaultProfiles` in `companion/core/ztecfg/profile.go` (**keep `be5100` first**).
2. **Preserve all safety gates**: Never bypass backup-before-write (`ErrBackupRequired`), `byte_identical` round-trip verification, SSH-before-closing-Telnet, `/Plugin ≥ 2.5 MiB`, or stock `uu`/`wanchen` protection.
3. **Add synthetic offline unit tests**:
   - In `companion/core/ztecfg/`: test `ProfileByID`, `ProfileByBoardOrModel`, `FirmwareSupported`, and `Encode → Decode → EnableLANTelnet` round-trip using a minimal fake XML snippet (never real router exports).
   - If `hwprofile` / `wifi` / `stocktune` / `tools/zte_cfg.py` was touched, add matching offline unit tests.
4. **Update docs honestly**:
   - Add the model to `docs/COMPATIBILITY.md` (mark as `🟡 待真机验收` until the user completes Step 6; only mark `✅ 真机验证` in `README.md` after live closure).

---

## Step 5: Run Offline CI Gate

Run every check matching modified areas before handing off for live testing:

```bash
cd companion && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
cd src/zteplus && test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=1 go test -race -count=1 ./...
python3 -m unittest discover -s tools -v
```

*(On macOS where `/var` symlinks to `/private/var`, prefix `companion` tests with `TMPDIR="$(python3 -c 'import os; print(os.path.realpath(os.environ.get("TMPDIR","/tmp")))')"` if `localui` path assertions fail.)*

---

## Step 6: Deliver Live Hardware Closure Checklist

AI cannot substitute for real-router verification. Hand the user the exact checklist from `docs/DEVICE-ADAPTATION.md` §4:
- **Tier 1**: Cold backup + `byte_identical` → enable temp Telnet → install persistent key SSH & close Telnet → **reboot router and verify SSH survives** → run factory stock restore at least once and confirm stock Web / Wi-Fi / WAN recover cleanly.
- **Tier 2**: Install ZTEPlus → verify `:9099`, `/Plugin ≥ 2.5 MiB`, stock Wi-Fi & FFE direct path → **reboot router and verify auto-start** → run standard uninstall cleanly with no network drop.
- Remind the user to check the PR checklist in `.github/PULL_REQUEST_TEMPLATE.md` and re-verify privacy redaction before opening the PR.
