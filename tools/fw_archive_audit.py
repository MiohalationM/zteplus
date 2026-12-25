#!/usr/bin/env python3
"""Read-only ZTE stock firmware archiver and offline reverse-engineering auditor.

Designed for core developers performing deep hardware adaptation:
  - `pull`: streams read-only bootloader, active kernel/rootfs MTD slot, and
    rootfs directories over SSH into a local `.gitignore`d directory
    (e.g. `work/<board>/fw-<ver>/`) with a strict `/Plugin` zero-write guard.
  - `audit`: performs a 100% offline reverse-engineering scan of a local
    archived firmware directory (`rootfs-*.tar` + optional `metadata.json` /
    `SHA256SUMS`), inspecting ELF binaries, kernel modules (`.ko`), plugin/LXC
    startup chains, and CSP/Web/FOTA structural markers without touching any
    router or unpacking the tarball to disk.
  - `diff`: performs a 100% offline cross-firmware comparison between two local
    archived firmware directories (e.g. `fw-7B4/` vs `fw-8B4/`).

Zero third-party dependencies (Python 3.10+ stdlib only).
Never commit archived firmware images or raw outputs to Git.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import struct
import subprocess
import sys
import tarfile
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Read-only rootfs paths streamed from ZTE routers (deliberately excludes
# /Plugin, /userconfig, /tmp, /var, /proc, /sys, /dev so zero user secrets or
# runtime state enter the archive).
DEFAULT_ROOTFS_DIRS = (
    "etc",
    "kmodule",
    "lxc",
    "sbin",
    "root",
    "bin",
    "home",
    "lib",
    "usr",
    "linuxrc",
)

KEY_BINARY_NAMES = {
    "pluginmgr",
    "lxcmgr",
    "lxc-start",
    "dlspeedplugind",
    "owdplugind",
    "cspd",
    "custom_webd",
    "httpd",
    "telnetd",
    "dropbear",
    "busybox",
    "iptables",
    "ip6tables",
    "xtables-multi",
    "iw",
    "wlanconfig",
    "apstats",
    "sendcmd",
    "upgradetest",
    "udhcpc",
    "dhcp4c",
}

CSP_MARKERS = (
    "TelnetCfg",
    "PortControl",
    "AutoUpgrade",
    "ScheduledUpgrade",
    "TimerSwitch",
    "UpgradeUserCfgEn",
    "NatPtMapping",
    "FWPM",
    "DHCP4sStaticAddr",
    "LEDCfg",
    "PluginInfo",
    "LXCInfo",
    "QDCfg",
    "EasyMesh",
    "e_exceed_max_user_preempt",
    "login_preempt",
    "appstore-gw",
)

KEY_HINT_RE = re.compile(rb"(?:SR|E)[0-9A-Z]{2,8}(?:Key|Iv)[0-9A-Za-z]{4,16}")
WIFI_MOD_RE = re.compile(
    r"(?:^|/)(?:mt_|mt7|mtk_hwifi|connac_if|qca_|ath|wifi|wlan|wltbl|cfg80211|mac80211|rtl)[a-zA-Z0-9_.-]*\.ko$",
    re.I,
)
ACCEL_MOD_RE = re.compile(
    r"(?:^|/)(?:ffe|hwnat|mtk_ppe|ppe|ecm|nss|npu|np|sfe|fastpath|switch|xdpi|rlt8226|zx279)[a-zA-Z0-9_.-]*\.ko$",
    re.I,
)
NETFILTER_MOD_RE = re.compile(
    r"(?:^|/)(?:xt_|ipt_|ip6t_|nf_|nft_)[a-zA-Z0-9_.-]*\.ko$",
    re.I,
)
BUSYBOX_VER_RE = re.compile(rb"BusyBox v\d+\.\d+\.\d+[^\x00\r\n]{0,40}")

ELF_MACHINES = {
    0x03: "x86",
    0x08: "MIPS",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}


@dataclass
class ELFInfo:
    path: str
    size: int
    bits: int
    endian: str
    machine: str
    static: bool
    interp: str = ""


@dataclass
class AuditReport:
    archive_dir: str
    rootfs_tar: str
    generated_at: str
    sha256_verified: dict[str, str] = field(default_factory=dict)
    total_tar_entries: int = 0
    total_regular_files: int = 0
    total_regular_bytes: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)
    key_binaries: list[dict[str, Any]] = field(default_factory=list)
    busybox_versions: list[str] = field(default_factory=list)
    kernel_modules: dict[str, list[str]] = field(
        default_factory=lambda: {"wifi": [], "accel": [], "netfilter": [], "other_count": 0}
    )
    persistence_hooks: list[str] = field(default_factory=list)
    csp_markers: dict[str, list[str]] = field(default_factory=dict)
    key_family_hints: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_elf_bytes(path: str, data: bytes, full_size: int) -> ELFInfo | None:
    """Parse minimal ELF header + PT_INTERP from a byte prefix (no external tools)."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return None
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return None
    bits = 32 if ei_class == 1 else 64
    endian_ch = "<" if ei_data == 1 else ">"
    endian_name = "little" if ei_data == 1 else "big"

    e_machine = struct.unpack_from(endian_ch + "H", data, 18)[0]
    machine = ELF_MACHINES.get(e_machine, f"0x{e_machine:x}")

    if bits == 64:
        e_phoff = struct.unpack_from(endian_ch + "Q", data, 32)[0]
        e_phentsize = struct.unpack_from(endian_ch + "H", data, 54)[0]
        e_phnum = struct.unpack_from(endian_ch + "H", data, 56)[0]
    else:
        e_phoff = struct.unpack_from(endian_ch + "I", data, 28)[0]
        e_phentsize = struct.unpack_from(endian_ch + "H", data, 42)[0]
        e_phnum = struct.unpack_from(endian_ch + "H", data, 44)[0]

    interp = ""
    is_static = True
    if e_phoff > 0 and e_phentsize >= 32 and e_phnum > 0:
        for idx in range(min(e_phnum, 64)):
            off = e_phoff + idx * e_phentsize
            if off + e_phentsize > len(data):
                break
            p_type = struct.unpack_from(endian_ch + "I", data, off)[0]
            if p_type == 3:  # PT_INTERP
                is_static = False
                if bits == 64:
                    p_offset = struct.unpack_from(endian_ch + "Q", data, off + 8)[0]
                    p_filesz = struct.unpack_from(endian_ch + "Q", data, off + 32)[0]
                else:
                    p_offset = struct.unpack_from(endian_ch + "I", data, off + 4)[0]
                    p_filesz = struct.unpack_from(endian_ch + "I", data, off + 16)[0]
                if p_offset + p_filesz <= len(data) and p_filesz <= 256:
                    raw_interp = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
                    interp = raw_interp.decode("ascii", "replace")
                break
            if p_type == 2:  # PT_DYNAMIC (fallback when PT_INTERP sits past prefix)
                is_static = False

    return ELFInfo(
        path=path,
        size=full_size,
        bits=bits,
        endian=endian_name,
        machine=machine,
        static=is_static,
        interp=interp,
    )


def parse_mtd_table(mtd_text: str) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for line in mtd_text.splitlines():
        m = re.match(r'^(mtd\d+):\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+"([^"]*)"', line.strip())
        if m:
            rows.append(
                {
                    "dev": m.group(1),
                    "size_hex": m.group(2),
                    "erasesize_hex": m.group(3),
                    "name": m.group(4),
                }
            )
    return rows


def parse_board_type(output: str) -> str | None:
    """Accept both stock labels, but never choose between conflicting IDs."""
    boards = {
        board.lower() for board in re.findall(
            r"^[ \t]*(?:boardtype|type)[ \t]*[:=][ \t]*([A-Za-z0-9_-]+)[ \t]*$",
            output, re.I | re.M,
        )
    }
    return boards.pop() if len(boards) == 1 else None


def detect_active_firmware_mtd(cmdline: str, mtd_rows: list[dict[str, str]]) -> str | None:
    """Prefer a direct MTD reference. Never infer slot order from row order."""
    explicit = set(re.findall(r"(?:^|\s)(?:ubi\.mtd=|root=/dev/mtdblock)(\d+)(?=,|\s|$)", cmdline))
    if explicit:
        if len(explicit) != 1:
            return None
        dev = "mtd" + explicit.pop()
        return dev if any(r["dev"] == dev for r in mtd_rows) else None

    # Only a single, consistently numbered A/B pair establishes a mapping.
    slots = []
    for row in mtd_rows:
        match = re.fullmatch(r"(kernel|rootfs|firmware|linux|system|os)[_-]?([012])", row["name"], re.I)
        if match:
            slots.append((match[1].lower(), int(match[2]), row["dev"]))
    if len(slots) != 2 or slots[0][0] != slots[1][0]:
        return None
    by_number = {number: dev for _, number, dev in slots}
    if set(by_number) not in ({0, 1}, {1, 2}):
        return None

    selected = set()
    for key, value in re.findall(r"(?:^|\s)(rootslot|boot_?flag|img_?idx|boot_?slot|active_?slot)=(\S+)",
                                 cmdline.lower()):
        if value not in ("0", "1", "2"):
            return None
        number = int(value)
        if key == "rootslot":  # 1/2, regardless of the MTD labels
            number += min(by_number) - 1
        elif key.replace("_", "") in ("bootflag", "imgidx"):  # 0/1
            number += min(by_number)
        # Generic slot labels must match the partition suffix directly.
        selected.add(by_number.get(number))
    return selected.pop() if len(selected) == 1 else None


def detect_bootloader_mtd(mtd_rows: list[dict[str, str]]) -> str | None:
    for r in mtd_rows:
        if re.search(r"u-?boot|bootloader", r["name"], re.I):
            return r["dev"]
    for r in mtd_rows:
        if r["dev"] == "mtd1":
            return "mtd1"
    return None


def parse_df_k_line(df_out: str) -> tuple[int, int] | None:
    """Return (used_kib, avail_kib) from BusyBox `df -k /Plugin` (handles wrapped lines)."""
    tokens: list[str] = []
    for line in df_out.splitlines()[1:]:
        tokens.extend(line.split())
    # Expected layout: <fs> <1k-blocks> <used> <avail> <use%> <mount>
    for i in range(len(tokens) - 4):
        if tokens[i + 4].endswith("%") and tokens[i + 1].isdigit() and tokens[i + 2].isdigit() and tokens[i + 3].isdigit():
            return int(tokens[i + 2]), int(tokens[i + 3])
    return None


def verify_sha256sums(archive_dir: Path) -> tuple[dict[str, str], list[str]]:
    sums_path = archive_dir / "SHA256SUMS"
    results: dict[str, str] = {}
    warnings: list[str] = []
    if not sums_path.is_file():
        warnings.append("SHA256SUMS not present in archive directory")
        return results, warnings
    for raw_line in sums_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        expected, fname = parts[0].lower(), parts[1].lstrip("*").strip()
        target = archive_dir / fname
        if not target.is_file():
            results[fname] = "MISSING"
            warnings.append(f"SHA256SUMS target missing: {fname}")
            continue
        actual = sha256_file(target)
        if actual == expected:
            results[fname] = "OK"
        else:
            results[fname] = f"MISMATCH (got {actual[:12]}, want {expected[:12]})"
            warnings.append(f"SHA256 mismatch for {fname}")
    return results, warnings


def find_rootfs_tar(archive_dir: Path) -> Path:
    candidates = sorted(archive_dir.glob("rootfs*.tar*"))
    if not candidates:
        raise FileNotFoundError(f"No rootfs*.tar* found in {archive_dir}")
    return candidates[0]


def _should_scan_strings(norm_path: str, size: int) -> bool:
    if size <= 0 or size > 12 * 1024 * 1024:
        return False
    base = os.path.basename(norm_path)
    if base in KEY_BINARY_NAMES:
        return True
    if base.endswith((".sh", ".lua", ".conf", ".cfg", ".ini", ".xml", ".js")):
        return size <= 2 * 1024 * 1024
    if "/lib/" in f"/{norm_path}" and re.search(r"(?:csp|db|zte|web|cfg|telnet|upgrade|plugin)", base, re.I):
        return size <= 6 * 1024 * 1024
    return False


def audit_archive(archive_dir: Path, *, show_key_hints: bool = False) -> AuditReport:
    """Offline reverse-engineering scan of a local archived firmware directory."""
    archive_dir = archive_dir.resolve()
    rootfs_tar = find_rootfs_tar(archive_dir)
    sha_res, warnings = verify_sha256sums(archive_dir)

    meta: dict[str, Any] = {}
    meta_path = archive_dir / "metadata.json"
    if meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception as exc:
            warnings.append(f"Failed to parse metadata.json: {exc}")

    report = AuditReport(
        archive_dir=str(archive_dir),
        rootfs_tar=rootfs_tar.name,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        sha256_verified=sha_res,
        metadata=meta,
        warnings=warnings,
    )

    wifi_mods: list[str] = []
    accel_mods: list[str] = []
    netfilter_mods: list[str] = []
    other_ko = 0
    persistence_hooks: list[str] = []
    marker_hits: dict[str, set[str]] = {m: set() for m in CSP_MARKERS}
    key_hints: set[str] = set()
    busybox_vers: set[str] = set()

    encoded_markers = [(m, m.encode("ascii")) for m in CSP_MARKERS]

    with tarfile.open(rootfs_tar, "r:*") as tf:
        for member in tf:
            report.total_tar_entries += 1
            norm = member.name.lstrip("./")
            if not norm:
                continue
            base = os.path.basename(norm)

            # Persistence / startup / LXC files (skip BusyBox applet symlink floods in lxc/lxclower/*bin)
            is_lxc_busybox_flood = norm.startswith(
                ("lxc/lxclower/bin/", "lxc/lxclower/sbin/", "lxc/lxclower/usr/bin/", "lxc/lxclower/usr/sbin/")
            ) and base not in ("busybox", "pluginmgr", "lxcmgr")
            if not is_lxc_busybox_flood and (
                norm.startswith(("etc/init.d/", "etc/rc", "lxc/"))
                or base in ("inittab", "rcS", "pluginmgr", "lxcmgr", "dlspeedplugind", "owdplugind")
            ):
                if member.isfile() or (member.issym() and not norm.startswith("lxc/lxclower/")):
                    persistence_hooks.append(norm)

            if not member.isfile():
                continue

            report.total_regular_files += 1
            report.total_regular_bytes += member.size

            # Kernel module classification
            if norm.endswith(".ko"):
                matched_cat = False
                if WIFI_MOD_RE.search(norm):
                    wifi_mods.append(norm)
                    matched_cat = True
                if ACCEL_MOD_RE.search(norm):
                    accel_mods.append(norm)
                    matched_cat = True
                if NETFILTER_MOD_RE.search(norm):
                    netfilter_mods.append(norm)
                    matched_cat = True
                if not matched_cat:
                    other_ko += 1
                continue

            want_elf = base in KEY_BINARY_NAMES
            want_strings = _should_scan_strings(norm, member.size)
            if not want_elf and not want_strings:
                continue

            fh = tf.extractfile(member)
            if fh is None:
                continue

            if want_strings:
                blob = fh.read()
                if want_elf:
                    info = parse_elf_bytes(norm, blob[:65536], member.size)
                    if info is not None:
                        report.key_binaries.append(asdict(info))
                if base == "busybox":
                    for bm in BUSYBOX_VER_RE.findall(blob):
                        busybox_vers.add(bm.decode("ascii", "replace").strip())
                for m_name, m_bytes in encoded_markers:
                    if m_bytes in blob:
                        marker_hits[m_name].add(norm)
                for km in KEY_HINT_RE.findall(blob):
                    token = km.decode("ascii", "replace")
                    if show_key_hints:
                        key_hints.add(token)
                    else:
                        # Mask suffix by default so even accidental sharing stays redacted
                        prefix = token[:8]
                        key_hints.add(f"{prefix}*** (len={len(token)})")
            else:
                head = fh.read(65536)
                info = parse_elf_bytes(norm, head, member.size)
                if info is not None:
                    report.key_binaries.append(asdict(info))

    report.key_binaries.sort(key=lambda item: item["path"])
    report.busybox_versions = sorted(busybox_vers)
    report.kernel_modules = {
        "wifi": sorted(set(wifi_mods)),
        "accel": sorted(set(accel_mods)),
        "netfilter": sorted(set(netfilter_mods)),
        "other_count": other_ko,
    }
    report.persistence_hooks = sorted(set(persistence_hooks))[:80]
    report.csp_markers = {k: sorted(v)[:10] for k, v in marker_hits.items() if v}
    report.key_family_hints = sorted(key_hints)
    return report


def render_audit_markdown(report: AuditReport) -> str:
    lines: list[str] = [
        f"# Firmware Offline Reverse-Engineering Audit (`{Path(report.archive_dir).name}`)",
        "",
        f"- **Generated**: `{report.generated_at}`",
        f"- **Rootfs Archive**: `{report.rootfs_tar}` ({report.total_regular_files} regular files, {report.total_regular_bytes / (1024 * 1024):.2f} MiB raw)",
    ]
    if report.metadata:
        board = report.metadata.get("board", "unknown")
        ver = report.metadata.get("firmware_version") or report.metadata.get("version") or "unknown"
        kernel = report.metadata.get("uname", "unknown")
        lines.append(f"- **Board / Firmware**: `{board}` / `{ver}`")
        lines.append(f"- **Kernel**: `{kernel}`")
    if report.sha256_verified:
        summary = ", ".join(f"`{k}`={v}" for k, v in sorted(report.sha256_verified.items()))
        lines.append(f"- **SHA256SUMS**: {summary}")
    if report.busybox_versions:
        lines.append(f"- **BusyBox**: {', '.join(f'`{v}`' for v in report.busybox_versions)}")
    if report.warnings:
        lines.append("")
        lines.append("> **Warnings**: " + "; ".join(report.warnings))

    lines.extend(["", "## 1. Key Binaries (ELF Inventory)", ""])
    if report.key_binaries:
        lines.append("| Path | Arch | Bits | Linkage | Size (KiB) |")
        lines.append("| :--- | :--- | :---: | :--- | ---: |")
        for b in report.key_binaries:
            link = "static" if b["static"] else f"dynamic (`{b['interp'] or 'PT_DYNAMIC'}`)"
            lines.append(f"| `{b['path']}` | {b['machine']} | {b['bits']} | {link} | {b['size'] / 1024:.1f} |")
    else:
        lines.append("_No key ELF binaries matched._")

    lines.extend(["", "## 2. Kernel Modules (`.ko`)", ""])
    lines.append(f"- **Wi-Fi ({len(report.kernel_modules['wifi'])})**: " + (", ".join(f"`{m}`" for m in report.kernel_modules["wifi"]) or "none"))
    lines.append(f"- **Hardware Accel / FFE / NPU ({len(report.kernel_modules['accel'])})**: " + (", ".join(f"`{m}`" for m in report.kernel_modules["accel"]) or "none"))
    lines.append(f"- **Netfilter / xtables ({len(report.kernel_modules['netfilter'])})**: " + (", ".join(f"`{m}`" for m in report.kernel_modules["netfilter"]) or "none"))
    lines.append(f"- **Other `.ko` count**: {report.kernel_modules['other_count']}")

    lines.extend(["", "## 3. CSP / Web / Upgrade / Key-Family Structural Markers", ""])
    if report.csp_markers:
        for marker, files in sorted(report.csp_markers.items()):
            lines.append(f"- **`{marker}`**: {', '.join(f'`{f}`' for f in files)}")
    else:
        lines.append("_No CSP markers found._")
    if report.key_family_hints:
        lines.append(f"- **Type-4 Key/IV family hints**: {', '.join(f'`{h}`' for h in report.key_family_hints)}")

    lines.extend(["", "## 4. Persistence & Startup Hooks (Sample)", ""])
    if report.persistence_hooks:
        for h in report.persistence_hooks[:40]:
            lines.append(f"- `{h}`")
    else:
        lines.append("_No persistence hooks matched._")
    lines.append("")
    return "\n".join(lines)


def _index_tar_files(tar_path: Path) -> dict[str, tuple[int, str]]:
    """Return {norm_path: (size, sha256)} for all regular files in a rootfs tar."""
    index: dict[str, tuple[int, str]] = {}
    with tarfile.open(tar_path, "r:*") as tf:
        for member in tf:
            if not member.isfile():
                continue
            norm = member.name.lstrip("./")
            fh = tf.extractfile(member)
            if fh is None:
                continue
            h = hashlib.sha256()
            for chunk in iter(lambda: fh.read(1 << 18), b""):
                h.update(chunk)
            index[norm] = (member.size, h.hexdigest())
    return index


def diff_archives(old_dir: Path, new_dir: Path) -> dict[str, Any]:
    """100% offline cross-firmware diff between two local archive directories."""
    old_tar = find_rootfs_tar(old_dir.resolve())
    new_tar = find_rootfs_tar(new_dir.resolve())
    old_idx = _index_tar_files(old_tar)
    new_idx = _index_tar_files(new_tar)

    old_keys = set(old_idx)
    new_keys = set(new_idx)
    added = sorted(new_keys - old_keys)
    removed = sorted(old_keys - new_keys)
    changed = sorted(
        k
        for k in (old_keys & new_keys)
        if old_idx[k][1] != new_idx[k][1]
    )

    def _is_critical(p: str) -> bool:
        b = os.path.basename(p)
        return (
            b in KEY_BINARY_NAMES
            or p.endswith(".ko")
            or p.startswith(("etc/init.d/", "lxc/"))
        )

    critical_changes = [
        {
            "path": p,
            "old_size": old_idx[p][0],
            "new_size": new_idx[p][0],
            "old_sha256": old_idx[p][1][:12],
            "new_sha256": new_idx[p][1][:12],
        }
        for p in changed
        if _is_critical(p)
    ]

    return {
        "old_archive": str(old_dir.resolve()),
        "new_archive": str(new_dir.resolve()),
        "old_rootfs": old_tar.name,
        "new_rootfs": new_tar.name,
        "added_count": len(added),
        "removed_count": len(removed),
        "changed_count": len(changed),
        "added": added[:100],
        "removed": removed[:100],
        "critical_changed": critical_changes,
        "changed_sample": changed[:100],
    }


def _ssh_base_cmd(host: str, user: str, key: str | None, port: int) -> list[str]:
    cmd = [
        "ssh",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "BatchMode=yes",
        "-o",
        "LogLevel=ERROR",
        "-p",
        str(port),
    ]
    if key:
        cmd.extend(["-i", key])
    cmd.append(f"{user}@{host}")
    return cmd


def _ssh_run_text(base_cmd: list[str], remote_cmd: str) -> str:
    proc = subprocess.run(
        [*base_cmd, remote_cmd],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return proc.stdout


def _ssh_stream_to_file(base_cmd: list[str], remote_cmd: str, dst: Path) -> int:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with dst.open("wb") as out:
        proc = subprocess.run(
            [*base_cmd, remote_cmd],
            check=True,
            stdout=out,
            stderr=subprocess.PIPE,
        )
        _ = proc
    return dst.stat().st_size


def cmd_pull(args: argparse.Namespace) -> int:
    base_cmd = _ssh_base_cmd(args.host, args.ssh_user, args.ssh_key, args.port)

    probe_script = (
        "BB=/lxc/lxclower/bin/busybox; [ -x \"$BB\" ] || BB=busybox; "
        "echo '===UNAME==='; uname -a; "
        "echo '===CMDLINE==='; cat /proc/cmdline 2>/dev/null || true; "
        "echo '===BOARDTYPE==='; cat /proc/capability/boardtype 2>/dev/null || true; "
        "echo '===VER==='; upgradetest getver 2>/dev/null || true; "
        "echo '===MTD==='; cat /proc/mtd 2>/dev/null || true; "
        "echo '===DF_BEFORE==='; $BB df -k /Plugin 2>/dev/null || df -k /Plugin 2>/dev/null || true"
    )
    raw = _ssh_run_text(base_cmd, probe_script)
    sections: dict[str, str] = {}
    cur = ""
    for line in raw.splitlines():
        if line.startswith("===") and line.endswith("==="):
            cur = line.strip("=")
            sections[cur] = ""
        elif cur:
            sections[cur] += line + "\n"

    df_before = parse_df_k_line(sections.get("DF_BEFORE", ""))
    mtd_rows = parse_mtd_table(sections.get("MTD", ""))
    cmdline = sections.get("CMDLINE", "").strip()
    uname = sections.get("UNAME", "").strip()

    board = args.board or parse_board_type(sections.get("BOARDTYPE", "")) or "unknown"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", board):
        print("[ERROR] invalid --board identifier", file=sys.stderr)
        return 2
    if board.lower() == "unknown":
        if not args.out_dir:
            print("[ERROR] unknown board, specify --board or an independent --out-dir", file=sys.stderr)
            return 2
        target = Path(args.out_dir)
        if target.exists() and (not target.is_dir() or any(target.iterdir())):
            print("[ERROR] unknown board requires a new or empty --out-dir", file=sys.stderr)
            return 2

    ver_tag = args.ver
    if not ver_tag:
        m = re.search(r"V\d+\.\d+\.\d+\.([0-9A-Za-z]+)", sections.get("VER", ""))
        ver_tag = m.group(1) if m else "unknown"

    out_dir = Path(args.out_dir) if args.out_dir else Path("work") / board / f"fw-{ver_tag}"
    out_dir.mkdir(parents=True, exist_ok=True)

    boot_mtd = detect_bootloader_mtd(mtd_rows)
    active_mtd = detect_active_firmware_mtd(cmdline, mtd_rows)
    if not active_mtd and not args.skip_mtd:
        print("[WARN] active firmware MTD unknown, skipping active slot dump", file=sys.stderr)
    archived_files: list[Path] = []

    if boot_mtd and not args.skip_mtd:
        dst = out_dir / f"{boot_mtd}-bootloader.bin"
        sz = _ssh_stream_to_file(base_cmd, f"cat /dev/{boot_mtd}", dst)
        print(f"[pull] {dst} ({sz} B)")
        archived_files.append(dst)

    if active_mtd and not args.skip_mtd:
        dst = out_dir / f"{active_mtd}-active-{ver_tag}.bin"
        sz = _ssh_stream_to_file(base_cmd, f"cat /dev/{active_mtd}", dst)
        print(f"[pull] {dst} ({sz} B)")
        archived_files.append(dst)

    # Stream read-only rootfs directories directly into local tar (zero router temp files)
    dir_args = " ".join(shlex.quote(d) for d in DEFAULT_ROOTFS_DIRS)
    rootfs_cmd = (
        "BB=/lxc/lxclower/bin/busybox; [ -x \"$BB\" ] || BB=busybox; "
        f"cd / && EXISTING=''; for d in {dir_args}; do [ -e \"$d\" ] && EXISTING=\"$EXISTING $d\"; done; "
        "$BB tar -cf - $EXISTING 2>/dev/null"
    )
    rootfs_dst = out_dir / f"rootfs-{ver_tag}.tar"
    sz = _ssh_stream_to_file(base_cmd, rootfs_cmd, rootfs_dst)
    print(f"[pull] {rootfs_dst} ({sz} B)")
    archived_files.append(rootfs_dst)

    df_after_raw = _ssh_run_text(
        base_cmd,
        "BB=/lxc/lxclower/bin/busybox; [ -x \"$BB\" ] || BB=busybox; $BB df -k /Plugin 2>/dev/null || df -k /Plugin 2>/dev/null || true",
    )
    df_after = parse_df_k_line(df_after_raw)
    if df_before and df_after and df_before[0] != df_after[0]:
        print(
            f"[ERROR] /Plugin used KiB changed during read-only pull: {df_before[0]} -> {df_after[0]}",
            file=sys.stderr,
        )
        return 2

    # Write SHA256SUMS and sanitized metadata.json
    sums_lines = [f"{sha256_file(p)}  {p.name}\n" for p in archived_files]
    (out_dir / "SHA256SUMS").write_text("".join(sums_lines), encoding="utf-8")

    meta = {
        "board": board,
        "firmware_version": ver_tag,
        "uname": uname,
        "cmdline": cmdline,
        "bootloader_mtd": boot_mtd,
        "active_firmware_mtd": active_mtd,
        "mtd_partitions": mtd_rows,
        "plugin_df_kib_before": df_before,
        "plugin_df_kib_after": df_after,
        "readonly_verified": (df_before == df_after) if (df_before and df_after) else None,
        "archived_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    (out_dir / "metadata.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[pull] archived cleanly to {out_dir} (readonly_verified={meta['readonly_verified']})")

    if not args.no_audit:
        report = audit_archive(out_dir, show_key_hints=args.show_key_hints)
        md = render_audit_markdown(report)
        (out_dir / "reverse-summary.md").write_text(md, encoding="utf-8")
        (out_dir / "reverse-summary.json").write_text(
            json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"[audit] wrote {out_dir / 'reverse-summary.md'} & reverse-summary.json")
    return 0


def cmd_audit(args: argparse.Namespace) -> int:
    archive_dir = Path(args.archive_dir)
    report = audit_archive(archive_dir, show_key_hints=args.show_key_hints)
    if args.write:
        (archive_dir / "reverse-summary.md").write_text(render_audit_markdown(report), encoding="utf-8")
        (archive_dir / "reverse-summary.json").write_text(
            json.dumps(asdict(report), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    if args.json:
        print(json.dumps(asdict(report), indent=2, ensure_ascii=False))
    else:
        print(render_audit_markdown(report))
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    res = diff_archives(Path(args.old_dir), Path(args.new_dir))
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"# Cross-Firmware Rootfs Diff: {res['old_rootfs']} -> {res['new_rootfs']}")
        print(f"- Added: {res['added_count']} | Removed: {res['removed_count']} | Changed: {res['changed_count']}")
        if res["critical_changed"]:
            print("\n## Critical Binary / Kernel Module / LXC Changes")
            for item in res["critical_changed"]:
                print(
                    f"- `{item['path']}`: {item['old_size']} B ({item['old_sha256']}) -> "
                    f"{item['new_size']} B ({item['new_sha256']})"
                )
        if res["added"]:
            print("\n## Added (up to 30)")
            for p in res["added"][:30]:
                print(f"- `{p}`")
        if res["removed"]:
            print("\n## Removed (up to 30)")
            for p in res["removed"][:30]:
                print(f"- `{p}`")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Read-only ZTE stock firmware archiver and offline reverse-engineering auditor (developer tool)."
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_pull = sub.add_parser("pull", help="Stream read-only firmware MTD + rootfs over SSH into local work/ directory")
    p_pull.add_argument("--host", required=True, help="Router IP (e.g. 192.168.6.1)")
    p_pull.add_argument("--ssh-user", default="Z500_w9bZ", help="SSH username")
    p_pull.add_argument("--ssh-key", default=None, help="Path to SSH private key")
    p_pull.add_argument("--port", type=int, default=22, help="SSH port")
    p_pull.add_argument("--board", default=None, help="Override board ID (default: auto from boardtype)")
    p_pull.add_argument("--ver", default=None, help="Override short firmware tag (e.g. 4B8)")
    p_pull.add_argument("--out-dir", default=None, help="Override local destination (default: work/<board>/fw-<ver>)")
    p_pull.add_argument("--skip-mtd", action="store_true", help="Archive rootfs tar only without raw MTD dumps")
    p_pull.add_argument("--no-audit", action="store_true", help="Skip automatic offline reverse-engineering audit after pull")
    p_pull.add_argument("--show-key-hints", action="store_true", help="Show unmasked local Type-4 key-family strings (local developer use only)")
    p_pull.set_defaults(func=cmd_pull)

    p_audit = sub.add_parser("audit", help="Run 100%% offline reverse-engineering audit on a local archived firmware directory")
    p_audit.add_argument("archive_dir", help="Local firmware archive directory (e.g. work/sr7310/fw-4B8)")
    p_audit.add_argument("--json", action="store_true", help="Emit JSON output")
    p_audit.add_argument("--write", action="store_true", help="Write reverse-summary.md & reverse-summary.json into archive_dir")
    p_audit.add_argument("--show-key-hints", action="store_true", help="Show unmasked local Type-4 key-family strings (local developer use only)")
    p_audit.set_defaults(func=cmd_audit)

    p_diff = sub.add_parser("diff", help="Run 100%% offline cross-firmware diff between two local archive directories")
    p_diff.add_argument("old_dir", help="Baseline archive directory (e.g. work/sr7410/fw-7B4)")
    p_diff.add_argument("new_dir", help="Upgraded archive directory (e.g. work/sr7410/fw-8B4)")
    p_diff.add_argument("--json", action="store_true", help="Emit JSON output")
    p_diff.set_defaults(func=cmd_diff)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
