#!/usr/bin/env python3
"""Community PC-side installer / restorer for zteplus on ZTE BE5100.

Implements the one-click install / restore loop from
`docs/ARCHITECTURE-DESIGN.md` §4.0:

    preflight      firmware / free space / bad blocks / switches / health
    gen-telnet-cfg decode stock config.bin, enable LAN Telnet with a fresh
                   random password, re-encode and verify the round trip
    bootstrap-ssh  deploy an independent /Plugin/apps/ssh32 with a *new*
                   per-user Ed25519 key, register the PluginInfo row, and
                   disable plaintext Telnet again by default
    install        cold stock backup -> verify -> budget -> upload -> config
                   -> PluginInfo row -> install-record.json
    upgrade-core   swap the proxy core safely (meow-rs dual-staging /
                   mihomo-lite stop-then-stream)
    rollback-core  restore a previous core from backups/core-history
    restore-stock  two-tier rollback driven by install-record.json

Every device interaction goes through `RouterTransport`, so the whole tool is
unit-tested offline.  Nothing here ever runs against a real router unless the
operator points it at one.

Safety rules baked in
---------------------
* never touch stock `uu` / `wanchen` / pre-existing `ssh32` PluginInfo rows;
* never write outside `/Plugin/zteplus`, `/Plugin/apps/zteplus` and the
  single installer-owned `PluginInfo` row;
* always keep the JFFS2 GC floor (>= 2.5 MiB) on `/Plugin`;
* `--dry-run` performs zero remote writes.
"""
from __future__ import annotations

import argparse
import base64
import datetime as _dt
import hashlib
import json
import os
import posixpath
import re
import secrets
import shutil
import string
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import zte_cfg  # noqa: E402

# ---------------------------------------------------------------------------
# Fixed device layout (must match src/zteplus/scripts/init.sh)
# ---------------------------------------------------------------------------
FIRMWARE_BASELINE = "V1.0.0.4B8.8000"
FIRMWARE_MIN = "V1.0.0.4B8.8000"

PKG_DIR = "/Plugin/zteplus"
APP_DIR = "/Plugin/apps/zteplus"
BIN_DIR = PKG_DIR + "/bin"
CORE_DIR = PKG_DIR + "/core"
PANEL_DIR = PKG_DIR + "/panel"
CONFIG_DIR = PKG_DIR + "/config"
CONFIG_PATH = CONFIG_DIR + "/config.json"
RULES_DIR = PKG_DIR + "/rules"
CHINA_IP_RULES_PATH = RULES_DIR + "/china-ip.mrs"
CHINA_IP_RULES_URL = (
    "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
    "113ba83fab9e7ac20a4ea7608764270ec7baa662/geo/geoip/cn.mrs"
)
CHINA_IP_RULES_SHA256 = "fd433638fa52f50a68faa91e2899899f51c02cf31bb300a4720e976e2873147d"
CHINA_IP_RULES_MAX_BYTES = 1024 * 1024
PLUGINS_DIR = PKG_DIR + "/plugins"
PLUGIN_CONFIG_DIR = PKG_DIR + "/plugin-config"
SSH32_DIR = "/Plugin/ssh32"
SSH32_APP_DIR = "/Plugin/apps/ssh32"

BUSYBOX = "/lxc/lxclower/bin/busybox"
RECORD_NAME = "install-record.json"

# Flash budget (docs/ARCHITECTURE-DESIGN.md §4.5).
FLASH_FLOOR_BYTES = 2_621_440  # 2.5 MiB JFFS2 GC floor
STAGING_HEADROOM_BYTES = 512 * 1024  # 512 KiB atomic-upload / JFFS2 staging headroom
MIB = 1024 * 1024

# Core registry: xz file name, estimated xz size, raw size and the upgrade
# strategy documented in §4.5.
CORES = {
    "meow-rs": {
        "xz": "meow-rs.xz",
        "estimated_xz": 4.85 * MIB,
        "estimated_raw": 12.46 * MIB,
        "strategy": "dual-tmpfs-staging",
        "label": "meow-rs 0.31.1 (MIT, default)",
    },
    "mihomo-lite": {
        "xz": "mihomo-lite.xz",
        "estimated_xz": 8.17 * MIB,
        "estimated_raw": 33.25 * MIB,
        "strategy": "stop-then-stream",
        "label": "mihomo-lite-lowmem v1.19.34 (GPL-3.0, fallback)",
    },
}
DEFAULT_CORE = "meow-rs"

# Extra budget line items from §4.5 (default meow-rs scenario).
BUDGET_ITEMS = {
    "daemon": 2.5 * MIB,
    "panel": 2.76 * MIB,
    "rules": 0.7 * MIB,
    "config": 0.25 * MIB,
}

# Reserved ports: never assign to a plugin or installer component.
RESERVED_PORTS = {
    "tcp/9099": "zteplus console",
    "tcp/9090": "proxy core API",
    "tcp/7890": "proxy mixed port",
    "tcp/7892": "proxy REDIRECT port",
    "tcp/1053": "fake-IP DNS",
    "tcp/1054": "real-IP adblock DNS",
    "udp/1053": "fake-IP DNS",
    "udp/1054": "real-IP adblock DNS",
    "tcp/1055": "filtered Fake-IP DNS",
    "udp/1055": "filtered Fake-IP DNS",
    "tcp/53": "stock dnsmasq",
    "udp/53": "stock dnsmasq",
    "tcp/14554": "uuplugin",
    "tcp/16363": "uuplugin",
    "udp/14554": "uuplugin",
    "udp/16363": "uuplugin",
    "tcp/8085": "stock custom_webd",
    "tcp/8086": "stock custom_webd",
}

# Silent-upgrade switches closed by `bootstrap-ssh --lock-upgrade`.
UPGRADE_SWITCHES = [
    ("CloudServer", 0, "AutoUpgrade", "0"),
    ("CloudServer", 0, "ScheduledUpgrade", "0"),
    ("TimeUpgrade", 0, "TimerSwitch", "0"),
    ("Upgrade", 0, "UpgradeUserCfgEn", "0"),
]

TELNET_USER = "root"
TELNET_PORT = 23
CPK_PUBKEY_FIELD = "trusted_ed25519_keys"

# install-record.json hardening: every value loaded from a record is checked
# against these allowlists before it can influence a remote command.
PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
PLUGIN_PATH_RE = re.compile(r"^/Plugin(?:/[A-Za-z0-9._-]+)+$")
UPGRADE_TABLES = {"CloudServer", "TimeUpgrade", "Upgrade"}
UPGRADE_FIELDS = {
    "AutoUpgrade",
    "ScheduledUpgrade",
    "TimerSwitch",
    "UpgradeUserCfgEn",
}
UPGRADE_VALUE_RE = re.compile(r"^[0-9]{1,3}$")
MAX_PLUGININFO_ROW = 4096

# A tiny valid starter rules file so `adblock.lists` points at a readable file
# even before the user imports a real rule set.
STARTER_ADS_TXT = (
    "# zteplus starter adblock list\n"
    "# One domain per line; wildcard host files are also supported.\n"
    "# Replace this file with a real list (for example from a rules provider).\n"
)



class SetupError(Exception):
    """A user-facing installer failure."""


# ---------------------------------------------------------------------------
# Small utilities
# ---------------------------------------------------------------------------
def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def stage_china_ip_rules(destination: str, source: str = "") -> str:
    """Fetch or verify the pinned compact MRS used by the daily routing mode."""
    if source:
        if not os.path.isfile(source):
            raise SetupError("China IP rules file does not exist: %s" % source)
        size = os.path.getsize(source)
        if size < 1 or size > CHINA_IP_RULES_MAX_BYTES:
            raise SetupError("China IP rules file must be between 1 byte and 1 MiB")
        if sha256_file(source) != CHINA_IP_RULES_SHA256:
            raise SetupError("China IP rules SHA-256 does not match the pinned version")
        shutil.copyfile(source, destination)
        return destination

    request = urllib.request.Request(
        CHINA_IP_RULES_URL,
        headers={"User-Agent": "zteplus-installer/0.4"},
    )
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            data = response.read(CHINA_IP_RULES_MAX_BYTES + 1)
    except (OSError, urllib.error.URLError) as exc:
        raise SetupError(
            "could not download the pinned China IP rules. Check installer internet access or pass --china-ip-rules"
        ) from exc
    if not data or len(data) > CHINA_IP_RULES_MAX_BYTES:
        raise SetupError("downloaded China IP rules have an invalid size")
    if sha256_bytes(data) != CHINA_IP_RULES_SHA256:
        raise SetupError("downloaded China IP rules failed SHA-256 verification")
    with open(destination, "wb") as fh:
        fh.write(data)
    return destination


def human_bytes(n: float) -> str:
    if n < 1024:
        return "%d B" % int(n)
    if n < MIB:
        return "%.1f KiB" % (n / 1024.0)
    return "%.2f MiB" % (n / float(MIB))


def timestamp() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


def random_password(length: int = 20) -> str:
    """A strong random password from a shell/URL-safe alphabet."""
    alphabet = string.ascii_letters + string.digits + "!#%+-_=.:"
    return "".join(secrets.choice(alphabet) for _ in range(length))


def random_token(nbytes: int = 24) -> str:
    """Base64url token, matching Go `util.RandomToken`."""
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------------
# Firmware comparison (mirror of plugins.CompareFirmware)
# ---------------------------------------------------------------------------
_FW_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$")


def parse_firmware(value: str):
    m = _FW_RE.match((value or "").strip())
    if not m:
        return None
    parts = [int(m.group(i)) for i in range(1, 5)]
    letter = m.group(5).upper()
    parts.append(ord(letter[0]) if letter else 0)
    parts.append(int(m.group(6) or 0))
    parts.append(int(m.group(7)))
    return tuple(parts)


def compare_firmware(current: str, minimum: str) -> int:
    cur, req = parse_firmware(current), parse_firmware(minimum)
    if cur is None or req is None:
        a, b = (current or "").lower(), (minimum or "").lower()
        return (a > b) - (a < b)
    return (cur > req) - (cur < req)


def require_firmware(current: str, minimum: str = FIRMWARE_MIN) -> None:
    if compare_firmware(current, minimum) < 0:
        raise SetupError(
            "firmware %r is older than the supported baseline %r"
            % (current, minimum)
        )


# ---------------------------------------------------------------------------
# Transport abstraction
# ---------------------------------------------------------------------------
class RouterTransport:
    """Minimal device transport: run shell commands, upload and download files.

    A transport only needs to implement ``run``, ``put`` and ``get``.  The
    installer never talks to the network directly, which keeps every flow
    testable offline with `FakeTransport`.
    """

    def run(self, command: str, timeout: int = 60) -> tuple[int, str, str]:
        raise NotImplementedError

    def put(self, local_path: str, remote_path: str) -> None:
        raise NotImplementedError

    def get(self, remote_path: str) -> bytes:
        raise NotImplementedError

    def close(self) -> None:
        pass

    # Convenience helpers used by the flows ------------------------------
    def must(self, command: str, timeout: int = 60) -> str:
        code, out, err = self.run(command, timeout=timeout)
        if code != 0:
            raise SetupError(
                "remote command failed (rc=%d): %s\n%s"
                % (code, command, (err or out).strip()[:600])
            )
        return out

    def exists(self, remote_path: str) -> bool:
        code, out, _ = self.run("test -e %s && echo yes || echo no" % shell_quote(remote_path))
        return code == 0 and out.strip().endswith("yes")

    def df_bytes(self, path: str = "/Plugin") -> int:
        out = self.must("df -k %s 2>/dev/null" % shell_quote(path))
        # BusyBox `df -k` prints a header line then one data line; long device
        # names (e.g. /dev/ubi0_0 on SR7410) wrap onto two lines leaving a
        # 5-field data line `[total, used, avail, use%, mount]`. Index available
        # KiB from the right whenever `use%` is at fields[-2].
        for raw in reversed(out.strip().splitlines()):
            fields = raw.split()
            if len(fields) < 4:
                continue
            avail_field = fields[-3] if (len(fields) >= 5 and fields[-2].endswith("%")) else fields[3]
            try:
                return int(avail_field) * 1024
            except ValueError:
                continue
        raise SetupError("cannot parse df output for %s: %r" % (path, out.strip()[:200]))


class SSHTransport(RouterTransport):
    """Transport over `ssh` (public-key auth, batch mode, pinned known_hosts)."""

    def __init__(self, host, user, key_path, *, bind_addr="", port=22, timeout=30,
                 known_hosts=None):
        self.host = host
        self.user = user
        self.key_path = key_path
        self.bind_addr = bind_addr
        self.port = port
        self.timeout = timeout
        self.known_hosts = known_hosts or os.path.join(ROOT, "keys", "known_hosts")

    def _base(self):
        cmd = ["ssh"]
        if self.bind_addr:
            cmd.extend(["-b", self.bind_addr])
        cmd.extend([
            "-i", self.key_path,
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "UserKnownHostsFile=" + self.known_hosts,
            "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=%d" % min(self.timeout, 15),
            "-p", str(self.port),
            "%s@%s" % (self.user, self.host),
        ])
        return cmd

    def run(self, command, timeout=60):
        proc = subprocess.run(
            self._base() + [command], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
        return proc.returncode, proc.stdout, proc.stderr

    def put(self, local_path, remote_path):
        """Stream the file over SSH stdin (no scp/SFTP required on the router).

        The remote command creates every missing parent directory, writes a
        temporary sibling and atomically renames it into place.
        """
        with open(local_path, "rb") as fh:
            data = fh.read()
        parent = posixpath.dirname(remote_path) or "/"
        command = (
            "mkdir -p %s && cat > %s && mv %s %s"
            % (shell_quote(parent), shell_quote(remote_path + ".tmp"),
               shell_quote(remote_path + ".tmp"), shell_quote(remote_path))
        )
        proc = subprocess.run(
            self._base() + [command], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180,
        )
        if proc.returncode != 0:
            raise SetupError(
                "ssh upload failed for %s: %s"
                % (remote_path, proc.stderr.decode("utf-8", "replace").strip()[:600])
            )

    def get(self, remote_path):
        proc = subprocess.run(
            self._base() + ["cat %s" % shell_quote(remote_path)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180,
        )
        if proc.returncode != 0:
            raise SetupError(
                "ssh download failed for %s: %s"
                % (remote_path, proc.stderr.decode("utf-8", "replace").strip()[:600])
            )
        return proc.stdout


class TelnetTransport(RouterTransport):
    """Transport over the LAN Telnet shell (bootstrap only).

    Telnet has no file transfer, so uploads go through base64 + `cat` and
    downloads through `base64` on the device.  This is only used before SSH
    exists; every later flow prefers `SSHTransport`.
    """

    def __init__(self, host, password, *, port=TELNET_PORT, user=TELNET_USER, timeout=8):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.timeout = timeout
        self._shell = None

    def _connect(self):
        if self._shell is not None:
            return self._shell
        import zsh_run  # local Telnet shell helper (stdlib only)
        self._shell = zsh_run.Shell(
            self.host, port=self.port, user=self.user,
            password=self.password, timeout=self.timeout,
        )
        return self._shell

    def run(self, command, timeout=60):
        try:
            shell = self._connect()
            wrapped = '%s; printf "\\n__ZTEPLUS_RC__=%%d\\n" $?' % command
            out = shell.run(wrapped, deadline=timeout)
        except Exception as exc:  # socket errors surface as rc != 0
            return 1, "", str(exc)
        lines = out.splitlines()
        for index in range(len(lines) - 1, -1, -1):
            match = re.match(r"^__ZTEPLUS_RC__=(\d+)$", lines[index].strip())
            if not match:
                continue
            rc = int(match.group(1))
            del lines[index]
            while lines and not lines[-1].strip():
                lines.pop()
            return rc, "\n".join(lines), ""
        return 1, out, "telnet: missing exit-status sentinel"

    def put(self, local_path, remote_path):
        with open(local_path, "rb") as fh:
            data = fh.read()
        payload = base64.b64encode(data).decode("ascii")
        self.must("mkdir -p %s" % shell_quote(os.path.dirname(remote_path)))
        self.must(": > %s" % shell_quote(remote_path))
        chunk = 512
        for i in range(0, len(payload), chunk):
            self.must("printf %%s %s >> %s"
                      % (shell_quote(payload[i:i + chunk]), shell_quote(remote_path)))
        self.must("base64 -d %s > %s.tmp && mv %s.tmp %s"
                  % (shell_quote(remote_path), shell_quote(remote_path),
                     shell_quote(remote_path), shell_quote(remote_path)))

    def get(self, remote_path):
        out = self.must("base64 %s 2>/dev/null" % shell_quote(remote_path))
        compact = re.sub(r"\s+", "", out)
        return base64.b64decode(compact)

    def close(self):
        if self._shell is not None:
            self._shell.close()
            self._shell = None


def shell_quote(value: str) -> str:
    """Single-quote a shell argument for the BusyBox shell."""
    return "'" + str(value).replace("'", "'\\''") + "'"


# ---------------------------------------------------------------------------
# Transport-level operations shared by every flow
# ---------------------------------------------------------------------------
def read_remote_text(transport, path, default=""):
    code, out, _ = transport.run("cat %s 2>/dev/null" % shell_quote(path))
    return out if code == 0 else default


def plugininfo_rows(transport) -> list[dict]:
    """Parse `sendcmd 1 DB p PluginInfo` into a list of row dicts.

    Fails closed: a non-zero exit status or non-empty but unparseable output
    raises `SetupError` instead of silently returning an empty table (which
    would make the caller believe row 0 is free and overwrite a stock row).
    """
    code, out, err = transport.run("sendcmd 1 DB p PluginInfo 2>/dev/null")
    if code != 0:
        raise SetupError(
            "cannot read PluginInfo (rc=%d): %s"
            % (code, (err or out).strip()[:300])
        )
    if not out.strip():
        return []
    rows: list[dict] = []
    current = None
    for raw in out.splitlines():
        line = raw.strip()
        row_match = re.search(r'<Row\s+No="(\d+)"', line)
        if row_match:
            current = {"row": int(row_match.group(1))}
            rows.append(current)
            continue
        dm = re.search(r'<DM\s+name="([^"]+)"\s+val="([^"]*)"', line)
        if dm and current is not None:
            current[dm.group(1)] = dm.group(2)
    if "<Row" in out and not rows:
        raise SetupError("PluginInfo output is unparseable: %r" % out.strip()[:300])
    if "<Tbl" not in out:
        raise SetupError("PluginInfo output is not a table: %r" % out.strip()[:300])
    return rows


def find_plugininfo_row(transport, plugin_id: str):
    for row in plugininfo_rows(transport):
        if row.get("ID") == plugin_id or row.get("Name") == plugin_id:
            return row
    return None


def next_plugininfo_row(transport) -> int:
    rows = plugininfo_rows(transport)
    return max([r["row"] for r in rows], default=-1) + 1


def read_plugininfo(transport) -> str:
    code, out, _ = transport.run("sendcmd 1 DB p PluginInfo 2>/dev/null")
    return out if code == 0 else ""


# ---------------------------------------------------------------------------
# Budget helpers
# ---------------------------------------------------------------------------
def core_spec(name: str) -> dict:
    if name not in CORES:
        raise SetupError("unknown core %r (choose from %s)" % (name, ", ".join(sorted(CORES))))
    return CORES[name]


def budget_plan(core: str, free_bytes: int, *, include_ssh: bool = False,
                panel_bytes: int | None = None, ca_bytes: int = 0,
                daemon_bytes: int | None = None, core_bytes: int | None = None,
                rules_bytes: int | None = None, scripts_bytes: int = 0,
                staging_bytes: int = 0) -> dict:
    """Compute the /Plugin budget for one core selection.

    ``panel_bytes``, ``daemon_bytes``, ``core_bytes`` and ``rules_bytes``
    override the fixed estimates with measured on-disk sizes once local
    artifacts are resolved.  ``staging_bytes`` reserves peak atomic-upload /
    JFFS2 headroom on top of the mandatory 2.5 MiB GC floor.
    """
    spec = core_spec(core)
    items = dict(BUDGET_ITEMS)
    if daemon_bytes is not None:
        items["daemon"] = int(daemon_bytes)
    if ca_bytes:
        items["subscription_ca"] = int(ca_bytes)
    items["core"] = int(core_bytes) if core_bytes is not None else spec["estimated_xz"]
    if panel_bytes is not None:
        items["panel"] = int(panel_bytes)
    if rules_bytes is not None:
        items["rules"] = int(rules_bytes)
    if scripts_bytes:
        items["scripts"] = int(scripts_bytes)
    if include_ssh:
        items["ssh32"] = 1.9 * MIB
    if staging_bytes:
        items["staging"] = int(staging_bytes)
    total = sum(items.values())
    after = free_bytes - total
    return {
        "core": core,
        "core_label": spec["label"],
        "strategy": spec["strategy"],
        "items": {k: int(v) for k, v in items.items()},
        "total": int(total),
        "free_before": int(free_bytes),
        "free_after": int(after),
        "floor": FLASH_FLOOR_BYTES,
        "ok": after >= FLASH_FLOOR_BYTES,
    }


def _actual_upload_budget(core: str, free_bytes: int,
                          uploads: list[tuple[str, str, str]], *,
                          include_ssh: bool = False, ca_bytes: int = 0) -> dict:
    """Compute peak /Plugin budget from actual resolved local file sizes."""
    spec = core_spec(core)
    daemon_remotes = {BIN_DIR + "/zteplus.xz", BIN_DIR + "/zteplus.xz.sha256"}
    core_remotes = {
        CORE_DIR + "/" + spec["xz"],
        CORE_DIR + "/" + spec["xz"] + ".sha256",
    }
    daemon_bytes = 0
    core_bytes = 0
    panel_bytes = 0
    rules_bytes = 0
    scripts_bytes = 0
    actual_ca = int(ca_bytes)
    for local, remote, _digest in uploads:
        size = os.path.getsize(local)
        if remote in daemon_remotes:
            daemon_bytes += size
        elif remote in core_remotes:
            core_bytes += size
        elif remote.startswith(PANEL_DIR + "/"):
            panel_bytes += size
        elif remote.startswith(RULES_DIR + "/"):
            rules_bytes += size
        elif remote.startswith(APP_DIR + "/"):
            scripts_bytes += size
        elif remote == CONFIG_DIR + "/ca-certificates.crt":
            actual_ca = size
    return budget_plan(
        core,
        free_bytes,
        include_ssh=include_ssh,
        daemon_bytes=daemon_bytes,
        core_bytes=core_bytes,
        panel_bytes=panel_bytes,
        rules_bytes=rules_bytes,
        scripts_bytes=scripts_bytes,
        ca_bytes=actual_ca,
        staging_bytes=STAGING_HEADROOM_BYTES,
    )


def render_budget(plan: dict) -> str:
    lines = ["flash budget (%s):" % plan["core_label"]]
    for name, size in sorted(plan["items"].items()):
        lines.append("  %-12s %10s" % (name, human_bytes(size)))
    lines.append("  %-12s %10s" % ("total", human_bytes(plan["total"])))
    lines.append("  %-12s %10s" % ("free before", human_bytes(plan["free_before"])))
    lines.append("  %-12s %10s" % ("free after", human_bytes(plan["free_after"])))
    lines.append("  %-12s %10s" % ("GC floor", human_bytes(plan["floor"])))
    lines.append("  %-12s %s" % ("verdict", "OK" if plan["ok"] else "INSUFFICIENT"))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
def collect_preflight(transport, *, core=DEFAULT_CORE, health=None) -> dict:
    """Read-only device gate check.  Never writes."""
    facts: dict = {"ok": True, "checks": []}

    def check(name, ok, detail):
        facts["checks"].append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            facts["ok"] = False

    firmware = read_remote_text(transport, "/proc/zte/verinfo/softVersion").strip()
    if not firmware:
        firmware = read_remote_text(transport, "/proc/zte/verinfo/othersoftVersion").strip()
    boardtype = read_remote_text(transport, "/proc/capability/boardtype").strip()
    profile = zte_cfg.profile_by_board_or_model("", boardtype) if boardtype else None
    fw_min = profile["firmware_min"] if profile else FIRMWARE_MIN
    facts["firmware"] = firmware
    if profile:
        facts["profile_id"] = profile["id"]
        facts["boardtype"] = boardtype
    ok = bool(firmware) and compare_firmware(firmware, fw_min) >= 0
    check("firmware", ok, "%s (require >= %s)" % (firmware or "unknown", fw_min))

    try:
        free = transport.df_bytes("/Plugin")
    except SetupError as exc:
        free = 0
        check("plugin space", False, str(exc))
    else:
        plan = budget_plan(core, free)
        facts["budget"] = plan
        check(
            "plugin space",
            plan["ok"],
            "free %s, need %s + %s floor"
            % (human_bytes(free), human_bytes(plan["total"]), human_bytes(FLASH_FLOOR_BYTES)),
        )

    bad = 0
    code, out, _ = transport.run(
        "n=0; for f in /sys/class/mtd/mtd*/bad_blocks; do "
        "[ -e \"$f\" ] || continue; n=$((n + $(cat \"$f\" 2>/dev/null || echo 0))); done; echo $n"
    )
    if code == 0:
        try:
            bad = int(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            bad = -1
    facts["bad_blocks"] = bad
    check("nand bad blocks", bad == 0, "%d bad blocks" % bad if bad >= 0 else "unknown")

    switches = {}
    code, out, _ = transport.run(
        "for t in CloudServer TimeUpgrade Upgrade; do sendcmd 1 DB p $t 2>/dev/null; done"
    )
    if code == 0:
        for name, value in re.findall(r'<DM\s+name="([^"]+)"\s+val="([^"]*)"', out):
            if name in ("AutoUpgrade", "ScheduledUpgrade", "TimerSwitch", "UpgradeUserCfgEn"):
                switches[name] = value
    facts["upgrade_switches"] = switches
    silent = [k for k, v in switches.items() if v == "1"]
    facts["warnings"] = facts.get("warnings", [])
    if silent:
        facts["warnings"].append(
            "silent-upgrade switches still open: %s (close them with "
            "`bootstrap-ssh --lock-upgrade`)" % ", ".join(sorted(silent))
        )
    # Optional hardening, not an install gate (docs §4.0 step 3).
    check("silent upgrade switches", True,
          "all closed" if not silent else "open: %s" % ", ".join(sorted(silent)))

    code, out, _ = transport.run("ip rule show 2>/dev/null")
    pref100 = bool(re.search(r"^100:.*lookup\s+1000", out or "", re.MULTILINE))
    facts["pref100_reserved"] = pref100
    check("pref 100 reservation", not pref100,
          "free" if not pref100 else "pref 100 already in use (tun_only reservation taken)")

    code, out, _ = transport.run("sendcmd 1 DB p PluginInfo 2>/dev/null | grep -c 'ID' || true")
    facts["plugininfo_rows"] = out.strip()
    check("plugin engine", True, "%s PluginInfo rows" % (out.strip() or "0"))

    if health is not None:
        facts["health"] = health
        check("health_check", bool(health.get("ok")), health.get("summary", ""))

    return facts


def render_preflight(facts: dict) -> str:
    lines = ["preflight:"]
    for entry in facts["checks"]:
        lines.append("  %-24s %s  %s" % (entry["name"], "PASS" if entry["ok"] else "FAIL", entry["detail"]))
    if facts.get("budget"):
        lines.append("")
        lines.append(render_budget(facts["budget"]))
    lines.append("")
    lines.append("  result: %s" % ("READY" if facts["ok"] else "BLOCKED"))
    for warning in facts.get("warnings", []):
        lines.append("  WARN: %s" % warning)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# gen-telnet-cfg
# ---------------------------------------------------------------------------
def _set_xml_field(xml: str, table: str, field: str, value: str) -> tuple[str, bool]:
    """Set `<DM name="field" val="..."/>` inside the first `<Row>` of a table.

    The value is XML-attribute escaped, the edit is confined to the matched
    `<Row>` element (never appended after `</Row>` or outside the table), and
    the re-serialised document is parsed again before it can be written.
    """
    table_pattern = re.compile(
        r'(<Tbl\s+name="%s"[^>]*>)(.*?)(</Tbl>)' % re.escape(table),
        re.DOTALL,
    )
    match = table_pattern.search(xml)
    if not match:
        return xml, False
    body = match.group(2)
    row_pattern = re.compile(r"(<Row\b[^>]*>)(.*?)(</Row>)", re.DOTALL)
    row_match = row_pattern.search(body)
    if not row_match:
        raise SetupError("config.xml table %r has no <Row> element" % table)
    row_body = row_match.group(2)
    escaped = xml_escape(str(value), {'"': "&quot;"})
    dm_pattern = re.compile(
        r'(<DM\s+name="%s"\s+val=")([^"]*)("(?:\s+[^>]*)?\s*/>)' % re.escape(field)
    )
    if dm_pattern.search(row_body):
        new_row_body = dm_pattern.sub(
            lambda m: m.group(1) + escaped + m.group(3), row_body, count=1
        )
    else:
        trailing = re.search(r"\n([ \t]*)$", row_body)
        if trailing:
            new_row_body = (
                row_body[: trailing.start()]
                + "\n" + trailing.group(1) + "  "
                + '<DM name="%s" val="%s"/>' % (field, escaped)
                + trailing.group(0)
            )
        else:
            new_row_body = row_body + '<DM name="%s" val="%s"/>' % (field, escaped)
    new_body = body[: row_match.start(2)] + new_row_body + body[row_match.end(2):]
    start, end = match.span(2)
    new_xml = xml[:start] + new_body + xml[end:]
    try:
        ET.fromstring(new_xml)
    except ET.ParseError as exc:
        raise SetupError(
            "edited config.xml is not well-formed after setting %s.%s: %s"
            % (table, field, exc)
        ) from None
    return new_xml, True


def _set_xml_row_field_where(
    xml: str, table: str, match_field: str, match_value: str, field: str, value: str
) -> tuple[str, bool]:
    """Update `field` inside the `<Row>` of `table` where `match_field == match_value`."""
    table_pattern = re.compile(
        r'(<Tbl\s+name="%s"[^>]*>)(.*?)(</Tbl>)' % re.escape(table),
        re.DOTALL,
    )
    match = table_pattern.search(xml)
    if not match:
        return xml, False
    body = match.group(2)
    row_pattern = re.compile(r"(<Row\b[^>]*>)(.*?)(</Row>)", re.DOTALL)
    cond_pattern = re.compile(
        r'<DM\s+name="%s"\s+val="%s"(?:\s+[^>]*)?\s*/>'
        % (re.escape(match_field), re.escape(match_value))
    )
    escaped = xml_escape(str(value), {'"': "&quot;"})
    dm_pattern = re.compile(
        r'(<DM\s+name="%s"\s+val=")([^"]*)("(?:\s+[^>]*)?\s*/>)' % re.escape(field)
    )
    for row_match in row_pattern.finditer(body):
        row_body = row_match.group(2)
        if not cond_pattern.search(row_body):
            continue
        if dm_pattern.search(row_body):
            new_row_body = dm_pattern.sub(
                lambda m: m.group(1) + escaped + m.group(3), row_body, count=1
            )
        else:
            new_row_body = row_body + '<DM name="%s" val="%s"/>' % (field, escaped)
        new_body = body[: row_match.start(2)] + new_row_body + body[row_match.end(2):]
        start, end = match.span(2)
        new_xml = xml[:start] + new_body + xml[end:]
        try:
            ET.fromstring(new_xml)
        except ET.ParseError as exc:
            raise SetupError(
                "edited config.xml is not well-formed after setting %s[%s=%s].%s: %s"
                % (table, match_field, match_value, field, exc)
            ) from None
        return new_xml, True
    return xml, False


def enable_lan_telnet(xml: str, password: str) -> tuple[str, dict]:
    """Patch TelnetCfg (and PortControl TELNET row) for LAN-only access."""
    changes = {}
    for table, field, value in (
        ("TelnetCfg", "TS_Enable", "1"),
        ("TelnetCfg", "Lan_Enable", "1"),
        ("TelnetCfg", "Wan_Enable", "0"),
        ("TelnetCfg", "TS_Port", str(TELNET_PORT)),
        ("TelnetCfg", "TS_UName", TELNET_USER),
        ("TelnetCfg", "TS_UPwd", password),
    ):
        xml, applied = _set_xml_field(xml, table, field, value)
        if not applied:
            raise SetupError("config.xml has no TelnetCfg table; cannot enable Telnet")
        changes["%s.%s" % (table, field)] = "<set>"
    xml, applied = _set_xml_row_field_where(xml, "PortControl", "ServName", "TELNET", "ServIPMode", "1")
    if applied:
        changes["PortControl[TELNET].ServIPMode"] = "1"
    return xml, changes


def disable_lan_telnet(xml: str) -> tuple[str, dict]:
    changes = {}
    for table, field, value in (
        ("TelnetCfg", "TS_Enable", "0"),
        ("TelnetCfg", "Lan_Enable", "0"),
        ("TelnetCfg", "Wan_Enable", "0"),
    ):
        xml, applied = _set_xml_field(xml, table, field, value)
        if applied:
            changes["%s.%s" % (table, field)] = value
    xml, applied = _set_xml_row_field_where(xml, "PortControl", "ServName", "TELNET", "ServIPMode", "0")
    if applied:
        changes["PortControl[TELNET].ServIPMode"] = "0"
    return xml, changes


def gen_telnet_cfg(config_bin_path: str, out_path: str, *, password: str | None = None,
                   disable: bool = False, log=None) -> dict:
    """Decode a stock config.bin, patch TelnetCfg, re-encode and verify."""
    log = log or (lambda _m: None)
    with open(config_bin_path, "rb") as fh:
        blob = fh.read()
    try:
        key_str, iv_str = zte_cfg.discover_key(blob)
        xml_bytes, chunk, _plain = zte_cfg.decode(blob, key_str, iv_str)
    except Exception as exc:
        raise SetupError("cannot decode %s: %s" % (config_bin_path, exc)) from None
    xml = xml_bytes.decode("utf-8", "replace")

    generated = None
    if disable:
        xml, changes = disable_lan_telnet(xml)
    else:
        generated = password or random_password()
        xml, changes = enable_lan_telnet(xml, generated)

    rebuilt = zte_cfg.encode(xml.encode("utf-8"), key_str, iv_str, chunk)
    # Round-trip integrity: decode the rebuilt container and compare XML.
    xml2, chunk2, _ = zte_cfg.decode(rebuilt, key_str, iv_str)
    if xml2 != xml.encode("utf-8") or chunk2 != chunk:
        raise SetupError("round-trip verification failed for the re-encoded config.bin")

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(out_path, "wb") as fh:
        fh.write(rebuilt)

    log("wrote %s (%d bytes, %d changes)" % (out_path, len(rebuilt), len(changes)))
    return {
        "out": out_path,
        "bytes": len(rebuilt),
        "sha256": sha256_bytes(rebuilt),
        "changes": changes,
        "telnet_password": generated,
        "roundtrip_ok": True,
        "chunk_size": chunk,
    }


# ---------------------------------------------------------------------------
# SSH key management
# ---------------------------------------------------------------------------
def generate_ssh_keypair(out_priv: str, *, comment: str = "zteplus") -> dict:
    """Generate a brand-new Ed25519 keypair (never shared, never shipped).

    Prefers `ssh-keygen` (so the user can inspect the key with normal tools);
    falls back to the pure-Python encoder in `tools/ed25519_pure.py`.
    """
    out_priv = os.path.abspath(out_priv)
    parent = os.path.dirname(out_priv)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if os.path.exists(out_priv):
        raise SetupError("refusing to overwrite existing key: %s" % out_priv)

    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen:
        proc = subprocess.run(
            [ssh_keygen, "-t", "ed25519", "-N", "", "-C", comment, "-f", out_priv],
            capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            with open(out_priv + ".pub", "r", encoding="utf-8") as fh:
                public_line = fh.read().strip()
            try:
                os.chmod(out_priv, 0o600)
            except OSError:
                pass
            return {
                "private_key": out_priv,
                "public_key_path": out_priv + ".pub",
                "public_key": public_line,
                "generator": "ssh-keygen",
            }
        # Fall through to the pure-Python encoder.

    import ed25519_pure
    pub, seed = ed25519_pure.generate_keypair()
    with open(out_priv, "wb") as fh:
        fh.write(ed25519_pure.openssh_private_key(seed, comment))
    try:
        os.chmod(out_priv, 0o600)
    except OSError:
        pass
    with open(out_priv + ".pub", "wb") as fh:
        fh.write(ed25519_pure.openssh_public_key(seed, comment))
    return {
        "private_key": out_priv,
        "public_key_path": out_priv + ".pub",
        "public_key": ("ssh-ed25519 " + base64.b64encode(pub).decode("ascii") + " " + comment).strip(),
        "generator": "ed25519_pure",
    }


def authorized_keys_line(public_key: str) -> str:
    parts = public_key.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise SetupError("unexpected public key format: %r" % public_key[:60])
    return parts[0] + " " + parts[1]


# ---------------------------------------------------------------------------
# File plan for `install`
# ---------------------------------------------------------------------------
def install_plan(*, core=DEFAULT_CORE, panel_source=None, ca_bundle=None,
                 include_china_ip_rules=True) -> list[dict]:
    """Describe every remote artifact the installer will create."""
    spec = core_spec(core)
    plan = [
        {"kind": "dir", "path": PKG_DIR},
        {"kind": "dir", "path": BIN_DIR},
        {"kind": "dir", "path": CORE_DIR},
        {"kind": "dir", "path": PANEL_DIR},
        {"kind": "dir", "path": CONFIG_DIR},
        {"kind": "dir", "path": RULES_DIR},
        {"kind": "dir", "path": PLUGINS_DIR},
        {"kind": "dir", "path": PLUGIN_CONFIG_DIR},
        {"kind": "dir", "path": APP_DIR},
        {"kind": "file", "path": BIN_DIR + "/zteplus.xz", "sha256_sidecar": True},
        {"kind": "file", "path": BIN_DIR + "/zteplus.xz.sha256"},
        {"kind": "file", "path": CORE_DIR + "/" + spec["xz"], "sha256_sidecar": True},
        {"kind": "file", "path": CORE_DIR + "/" + spec["xz"] + ".sha256"},
        {"kind": "file", "path": CONFIG_PATH},
        {"kind": "file", "path": RULES_DIR + "/ads.txt"},
        {"kind": "file", "path": APP_DIR + "/init.sh"},
        {"kind": "file", "path": APP_DIR + "/zteplus-watchdog-cleanup.sh"},
        {"kind": "file", "path": APP_DIR + "/control"},
        {"kind": "file", "path": APP_DIR + "/start.sh"},
        {"kind": "file", "path": APP_DIR + "/stop.sh"},
        {"kind": "panel", "path": PANEL_DIR, "source": panel_source},
    ]
    if include_china_ip_rules:
        plan.append({"kind": "file", "path": CHINA_IP_RULES_PATH})
    if ca_bundle:
        plan.append({"kind": "file", "path": CONFIG_DIR + "/ca-certificates.crt"})
    return plan


def render_install_plan(plan, budget) -> str:
    lines = ["install plan:"]
    for entry in plan:
        marker = {"dir": "mkdir", "file": "upload", "panel": "panel"}[entry["kind"]]
        lines.append("  %-6s %s" % (marker, entry["path"]))
    lines.append("")
    lines.append(render_budget(budget))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PluginInfo row management
# ---------------------------------------------------------------------------
def plugininfo_commands(plugin_id: str, row: int, start_cmd: str, stop_cmd: str,
                        view_name: str | None = None) -> list[str]:
    view = view_name or "DEV.PluginInfo%d" % (row + 1)
    return [
        "sendcmd 1 DB set PluginInfo %d ViewName %s" % (row, view),
        "sendcmd 1 DB set PluginInfo %d ID %s" % (row, plugin_id),
        "sendcmd 1 DB set PluginInfo %d Name %s" % (row, plugin_id),
        "sendcmd 1 DB set PluginInfo %d Status 2" % row,
        "sendcmd 1 DB set PluginInfo %d Enable 1" % row,
        "sendcmd 1 DB set PluginInfo %d StartMode 1" % row,
        "sendcmd 1 DB set PluginInfo %d Version 1.0.0" % row,
        "sendcmd 1 DB set PluginInfo %d AllocatedDiskSpace 2048" % row,
        "sendcmd 1 DB set PluginInfo %d AllocatedMemory 2048" % row,
        "sendcmd 1 DB set PluginInfo %d StartCMD \"%s\"" % (row, start_cmd),
        "sendcmd 1 DB set PluginInfo %d StopCMD \"%s\"" % (row, stop_cmd),
    ]


def expected_start_cmd(plugin_id: str) -> str:
    return "/bin/sh /apps/apps/%s/start.sh" % plugin_id


def resolve_plugininfo_row(transport, plugin_id: str, *, expected_startcmd: str | None = None):
    """Find the live row and refuse to act on it when StartCMD does not match."""
    row = find_plugininfo_row(transport, plugin_id)
    if row is None:
        return None
    live = row.get("StartCMD")
    if expected_startcmd and live != expected_startcmd:
        raise SetupError(
            "PluginInfo row %s for %s has StartCMD %r, expected %r; refusing to touch it"
            % (row.get("row"), plugin_id, live, expected_startcmd)
        )
    return row


def register_plugininfo(transport, plugin_id: str, *, dry_run: bool = False) -> dict:
    existing = find_plugininfo_row(transport, plugin_id)
    if existing is not None:
        return {"row": existing["row"], "created": False, "commands": [],
                "plugininfo_id": plugin_id, "plugininfo_created": False}
    start_cmd = expected_start_cmd(plugin_id)
    stop_cmd = "/bin/sh /apps/apps/%s/stop.sh" % plugin_id
    if dry_run:
        row = next_plugininfo_row(transport)
        return {"row": row, "created": True,
                "commands": plugininfo_commands(plugin_id, row, start_cmd, stop_cmd),
                "plugininfo_id": plugin_id, "plugininfo_created": True}

    before_rows = plugininfo_rows(transport)
    before = {r["row"] for r in before_rows}
    transport.must("sendcmd 1 DB addr PluginInfo")
    # Discover the exact newly created row before issuing any DB set command.
    after_rows = plugininfo_rows(transport)
    created_rows = [r for r in after_rows if r["row"] not in before]
    if len(created_rows) != 1:
        raise SetupError(
            "PluginInfo addr did not create exactly one new row (before=%s after=%s)"
            % (sorted(before), [r["row"] for r in after_rows])
        )
    new_row = created_rows[0]
    if new_row.get("ID") or new_row.get("Name"):
        raise SetupError(
            "newly created PluginInfo row %s is unexpectedly populated (%r/%r); refusing to write"
            % (new_row["row"], new_row.get("ID"), new_row.get("Name"))
        )
    row = new_row["row"]
    commands = plugininfo_commands(plugin_id, row, start_cmd, stop_cmd)
    for command in commands:
        transport.must(command)
    transport.must("sendcmd 1 DB save && sync")
    return {"row": row, "created": True, "commands": commands,
            "plugininfo_id": plugin_id, "plugininfo_created": True}


def remove_plugininfo(transport, plugin_id: str, *, dry_run: bool = False) -> dict:
    row = resolve_plugininfo_row(
        transport, plugin_id, expected_startcmd=expected_start_cmd(plugin_id)
    )
    if row is None:
        return {"removed": False, "row": None}
    if not dry_run:
        transport.must("sendcmd 1 DB delr PluginInfo %d" % row["row"])
        transport.must("sendcmd 1 DB save && sync")
    return {"removed": True, "row": row["row"]}


# ---------------------------------------------------------------------------
# Config generation
# ---------------------------------------------------------------------------
def build_config(*, core=DEFAULT_CORE, mode="hybrid", trusted_keys=None,
                 firmware=FIRMWARE_BASELINE, allow_unsigned=False,
                 model_name=None, memory_limit_mb=None) -> dict:
    """Generate the initial /Plugin/zteplus/config/config.json."""
    spec = core_spec(core)
    eff_model = (model_name or "").strip() or "BE5100 / ZXSLC SR7100"
    eff_mem_limit = int(memory_limit_mb) if memory_limit_mb is not None else 128
    config = {
        "schema_version": 1,
        "listen": "0.0.0.0:9099",
        "runtime_dir": "/var/run/zteplus",
        "panel_dir": PANEL_DIR,
        "model_name": eff_model,
        "core": {
            "driver": core,
            "xz_path": CORE_DIR + "/" + spec["xz"],
            "china_ip_rules_path": CHINA_IP_RULES_PATH,
            "api_secret": random_token(24),
            "subscription_interval_hours": 12,
            "subscription_max_bytes": 2 * MIB,
            "log_level": "warning",
            "memory_limit_mb": eff_mem_limit,
            "pin_cpu": 1,
        },
        "proxy": {
            "daily": True,
            "mode": mode,
            "mixed_port": 7890,
            "redir_port": 7892,
            "fake_dns_port": 1053,
            "real_dns_port": 1054,
            "api_port": 9090,
            "dns_upstream": "127.0.0.1:53",
            "dns_response_rules": True,
            "tun_name": "tun0",
            "tun_stack": "system",
            "bind_address": "192.168.5.1",
            "allow_lan": True,
            "fake_ip_cidr": "198.18.0.0/16",
            "ads_enabled": True,
        },
        "dataplane": {
            "br_iface": "br0",
            "lan_cidr": "192.168.5.0/24",
            "fwmark": "0x00100000",
            "route_table": 1000,
            "rule_pref": 100,
            "anti_dot": False,
            "quic_reject": True,
            "uu_ports": [14554, 16363],
            "default_role": "smart",
        },
        "adblock": {
            "enabled": True,
            "block_mode": "nxdomain",
            "pause_minutes": 5,
            "lists": [RULES_DIR + "/ads.txt"],
            "ring_size": 500,
        },
        "auth": {
            "setup_complete": False,
            "ha_token": random_token(24),
            "session_ttl_hours": 12,
            "login_max_failures": 5,
            "login_window_seconds": 60,
            "login_lockout_seconds": 300,
            # Secure default: unsigned .cpk packages are rejected unless the
            # operator explicitly opts into the development flag.
            "require_signature": not allow_unsigned,
        },
        "notifications": {
            "cooldown_minutes": 10,
            "preferences": {
                "pcdn_ratio": True,
                "safe_mode": True,
                "core_crash": True,
                "plugin_low_space": True,
            },
        },
        "pcdn": {
            "enabled": False,
            "ratio_threshold": 0.80,
            "min_upload_mib": 512,
            "window_minutes": 60,
        },
        "plugins": {
            "dir": PLUGINS_DIR,
            "config_dir": PLUGIN_CONFIG_DIR,
            "flash_floor_bytes": FLASH_FLOOR_BYTES,
            "memory_cap_mb": 32,
            "current_firmware": firmware,
        },
        "devices": {},
    }
    if trusted_keys:
        config["auth"][CPK_PUBKEY_FIELD] = list(trusted_keys)
    return config


def validate_config(config: dict) -> None:
    """Mirror the redlines in internal/config.Validate."""
    if not config.get("listen"):
        raise SetupError("config: listen must not be empty")
    if config["proxy"]["mode"] not in ("bypass", "explicit", "hybrid", "tun_only"):
        raise SetupError("config: invalid proxy mode %r" % config["proxy"]["mode"])
    if config["core"]["driver"] not in CORES:
        raise SetupError("config: unsupported core driver %r" % config["core"]["driver"])
    pcdn = config.get("pcdn")
    if pcdn is not None:
        try:
            ratio = float(pcdn["ratio_threshold"])
            window = int(pcdn["window_minutes"])
        except (KeyError, TypeError, ValueError):
            raise SetupError("config: pcdn thresholds are malformed") from None
        if not (0 < ratio <= 10):
            raise SetupError("config: pcdn ratio threshold must be in (0,10]")
        if not (1 <= window <= 1440):
            raise SetupError("config: pcdn window must be 1..1440 minutes")
    if config["proxy"]["tun_stack"] != "system":
        raise SetupError("config: tun.stack must be system (gVisor is forbidden on 4B8)")
    if config["plugins"]["flash_floor_bytes"] < FLASH_FLOOR_BYTES:
        raise SetupError("config: flash floor below the mandatory 2.5 MiB GC line")
    for key in ("mixed_port", "redir_port", "fake_dns_port", "real_dns_port", "api_port"):
        port = config["proxy"][key]
        if not (1 <= port <= 65535):
            raise SetupError("config: port %s out of range" % key)
    # The core's own listeners are allowed; everything else must avoid a
    # reserved stock service.
    own = {"tcp/7890", "tcp/7892", "tcp/9090", "tcp/1053", "tcp/1054",
           "udp/1053", "udp/1054"}
    for key, proto in (("mixed_port", "tcp"), ("redir_port", "tcp"),
                       ("api_port", "tcp"), ("fake_dns_port", "udp"),
                       ("real_dns_port", "udp")):
        token = "%s/%d" % (proto, config["proxy"][key])
        if token in RESERVED_PORTS and token not in own:
            raise SetupError("config: %s collides with %s" % (token, RESERVED_PORTS[token]))


def config_json(config: dict) -> bytes:
    return (json.dumps(config, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Install record
# ---------------------------------------------------------------------------
def new_install_record(*, host, firmware, core, mode, bind_addr, backup_dir,
                       created_paths, plugininfo_row, ssh_state, telnet_modified,
                       upgrade_switches_modified, trusted_keys, panel_source=None,
                       plugininfo_id="zteplus", plugininfo_created=True):
    return {
        "schema_version": 1,
        "product": "zteplus",
        "version": "1.0.0",
        "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
        "host": host,
        "firmware": firmware,
        "core": core,
        "mode": mode,
        "bind_addr": bind_addr,
        "backup_dir": backup_dir,
        "created_paths": list(created_paths),
        "plugininfo_id": plugininfo_id,
        "plugininfo_row": plugininfo_row,
        "plugininfo_created": bool(plugininfo_created),
        "ssh": ssh_state,
        "telnet": telnet_modified,
        "upgrade_switches": upgrade_switches_modified,
        "trusted_cpk_keys": list(trusted_keys or []),
        "panel_source": panel_source,
        "pre_existing": {
            "ssh32_dir": ssh_state.get("pre_existing_dir", False),
            "ssh32_plugininfo": ssh_state.get("pre_existing_row", False),
            "telnet_enabled": telnet_modified.get("was_enabled", False),
        },
    }


def write_install_record(path: str, record: dict) -> None:
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(record, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def _valid_plugin_path(path) -> bool:
    return (
        isinstance(path, str)
        and bool(PLUGIN_PATH_RE.match(path))
        and ".." not in path.split("/")
        and "\\" not in path
        and "\x00" not in path
    )


def _valid_plugin_id(value) -> bool:
    return isinstance(value, str) and bool(PLUGIN_ID_RE.match(value))


def _valid_row_no(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_PLUGININFO_ROW


def _validate_install_record(record: dict) -> None:
    """Reject untrusted/malformed records before they drive remote commands."""
    if not isinstance(record, dict):
        raise SetupError("install record is not a JSON object")
    host = record.get("host")
    if not isinstance(host, str) or not re.match(r"^[A-Za-z0-9._:-]{1,255}$", host):
        raise SetupError("install record has an invalid host")
    if record.get("core") is not None and record.get("core") not in CORES:
        raise SetupError("install record has an invalid core %r" % record.get("core"))
    if record.get("mode") is not None and record.get("mode") not in (
            "bypass", "explicit", "hybrid", "tun_only"):
        raise SetupError("install record has an invalid mode %r" % record.get("mode"))
    bind = record.get("bind_addr", "")
    if not isinstance(bind, str) or (bind and not re.match(r"^[0-9A-Fa-f:.]{1,64}$", bind)):
        raise SetupError("install record has an invalid bind_addr")
    backup_dir = record.get("backup_dir", "")
    if not isinstance(backup_dir, str) or len(backup_dir) > 4096 or "\x00" in backup_dir:
        raise SetupError("install record has an invalid backup_dir")
    paths = record.get("created_paths", [])
    if not isinstance(paths, list) or not all(_valid_plugin_path(p) for p in paths):
        raise SetupError("install record contains an unsafe created_path")
    row = record.get("plugininfo_row")
    if row is not None and not _valid_row_no(row):
        raise SetupError("install record has an invalid plugininfo_row")
    if "plugininfo_created" in record and not isinstance(record["plugininfo_created"], bool):
        raise SetupError("install record plugininfo_created must be a boolean")
    plugin_id = record.get("plugininfo_id", "zteplus")
    if not _valid_plugin_id(plugin_id):
        raise SetupError("install record has an invalid plugininfo_id")
    ssh = record.get("ssh") or {}
    if not isinstance(ssh, dict):
        raise SetupError("install record ssh block is not an object")
    ssh_row = ssh.get("plugininfo_row")
    if ssh_row is not None and not _valid_row_no(ssh_row):
        raise SetupError("install record has an invalid ssh.plugininfo_row")
    for key in ("installer_created_dir", "installer_created_row",
                "pre_existing_dir", "pre_existing_row"):
        value = ssh.get(key)
        if value is not None and not isinstance(value, bool):
            raise SetupError("install record ssh.%s must be a boolean" % key)
    telnet = record.get("telnet") or {}
    if not isinstance(telnet, dict):
        raise SetupError("install record telnet block is not an object")
    for key in ("modified", "was_enabled"):
        value = telnet.get(key)
        if value is not None and not isinstance(value, bool):
            raise SetupError("install record telnet.%s must be a boolean" % key)
    switches = record.get("upgrade_switches") or {}
    if not isinstance(switches, dict):
        raise SetupError("install record upgrade_switches block is not an object")
    original = switches.get("original", [])
    if not isinstance(original, list):
        raise SetupError("install record upgrade_switches.original must be a list")
    for entry in original:
        if not isinstance(entry, list) or len(entry) != 4:
            raise SetupError("install record has a malformed upgrade switch entry")
        table, switch_row, field, value = entry
        if (table not in UPGRADE_TABLES
                or not isinstance(switch_row, int) or isinstance(switch_row, bool)
                or switch_row != 0
                or field not in UPGRADE_FIELDS
                or not isinstance(value, str)
                or not re.match(r"^[0-9]{0,3}$", value)):
            raise SetupError("install record has an unsafe upgrade switch entry")
    keys = record.get("trusted_cpk_keys", [])
    if not isinstance(keys, list) or not all(
            isinstance(k, str) and re.match(r"^[A-Za-z0-9+/=_-]{1,256}$", k) for k in keys):
        raise SetupError("install record has an invalid trusted_cpk_keys entry")


def load_install_record(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        record = json.load(fh)
    if isinstance(record, dict) and "ssh" not in record and "ssh32" in record:
        record["ssh"] = record.pop("ssh32")
    _validate_install_record(record)
    if "plugininfo_created" not in record:
        record["plugininfo_created"] = record.get("plugininfo_row") is not None
    return record


# ---------------------------------------------------------------------------
# Core upgrade / rollback
# ---------------------------------------------------------------------------
def core_swap_commands(core: str, *, new_xz_sha256: str,
                       tmpfs: str = "/var/run/zteplus",
                       replace_in_place: bool = False) -> list[str]:
    """Commands that replace the on-flash core safely.

    `meow-rs` can stage two decompressed copies in the 64 MiB tmpfs
    (2 x 12.46 MiB) and validate the new binary before switching;
    `mihomo-lite` (33.25 MiB raw) must stream the replacement.

    Both paths share the same finish: write the `.sha256` sidecar, stop the old
    daemon, delete the stale decompressed cache in tmpfs, then restart detached.
    A blocking foreground `start.sh` is never invoked.

    The new package must already be uploaded to
    ``<tmpfs>/staging/<core>.xz`` (see `staged_core_path`).
    """
    spec = core_spec(core)
    target = CORE_DIR + "/" + spec["xz"]
    sha_sidecar = target + ".sha256"
    staged = staged_core_path(core, tmpfs)
    ver_flag = "-V" if core == "meow-rs" else "-v"
    cached = "%s/bin/%s" % (tmpfs, core)
    commands = [
        "mkdir -p %s %s/staging %s/bin" % (CORE_DIR, tmpfs, tmpfs),
        "test \"$(%s sha256sum %s | %s awk '{print $1}')\" = %s"
        % (BUSYBOX, shell_quote(staged), BUSYBOX, new_xz_sha256),
    ]
    if spec["strategy"] == "dual-tmpfs-staging":
        commands += [
            "%s xzcat %s > %s/new-core" % (BUSYBOX, shell_quote(staged), tmpfs),
            "chmod 0755 %s/new-core" % tmpfs,
            "%s/new-core %s" % (tmpfs, ver_flag),
        ]
    if replace_in_place:
        # Tight flash: the caller verified the PC-side backup first.  Stop the
        # service, remove the old package, then copy the new one into place.
        commands += [
            "/bin/sh %s/stop.sh 2>/dev/null || true" % APP_DIR,
            "rm -f %s %s" % (shell_quote(target), shell_quote(sha_sidecar)),
            "cp %s %s" % (shell_quote(staged), shell_quote(target)),
        ]
    else:
        commands += [
            "cp %s %s.new" % (shell_quote(staged), shell_quote(target)),
            "mv %s.new %s" % (shell_quote(target), shell_quote(target)),
        ]
    commands += [
        "printf '%s  %s\\n' %s %s > %s"
        % (new_xz_sha256, spec["xz"], shell_quote(new_xz_sha256),
           shell_quote(spec["xz"]), shell_quote(sha_sidecar)),
        "/bin/sh %s/stop.sh 2>/dev/null || true" % APP_DIR,
        "rm -f %s" % shell_quote(cached),
        "%s nohup /bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &" % (BUSYBOX, APP_DIR),
    ]
    if spec["strategy"] == "dual-tmpfs-staging":
        commands.append("rm -f %s/new-core" % tmpfs)
    return commands


def staged_core_path(core: str, tmpfs: str = "/var/run/zteplus") -> str:
    """Canonical remote staging path for a new core package."""
    return tmpfs + "/staging/" + core_spec(core)["xz"]


def remote_file_size(transport, remote_path: str) -> int:
    code, out, _ = transport.run(
        "%s wc -c < %s 2>/dev/null" % (BUSYBOX, shell_quote(remote_path))
    )
    if code != 0 or not out.strip():
        return 0
    try:
        return int(out.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return 0


def plan_core_upgrade(*, core, new_xz_path, history_dir, free_bytes,
                      old_size: int = 0) -> dict:
    """Validate the new .xz and compute the swap plan (no remote writes)."""
    if not os.path.isfile(new_xz_path):
        raise SetupError("new core package not found: %s" % new_xz_path)
    spec = core_spec(core)
    size = os.path.getsize(new_xz_path)
    digest = sha256_file(new_xz_path)
    if size > 20 * MIB:
        raise SetupError("core package is %d bytes, above the 20 MiB sanity limit" % size)
    if free_bytes < FLASH_FLOOR_BYTES:
        raise SetupError(
            "/Plugin free space %s is already below the 2.5 MiB GC floor" % human_bytes(free_bytes)
        )
    # Atomic replacement needs room for the old package plus the new .new file.
    atomic_ok = free_bytes - size >= FLASH_FLOOR_BYTES
    # Fallback: remove the old package first (service downtime) and keep the
    # net result above the GC floor.
    replace_ok = free_bytes + old_size - size >= FLASH_FLOOR_BYTES
    if not atomic_ok and not replace_ok:
        raise SetupError(
            "core package %s does not fit safely: free=%s new=%s old=%s floor=%s"
            % (spec["xz"], human_bytes(free_bytes), human_bytes(size),
               human_bytes(old_size), human_bytes(FLASH_FLOOR_BYTES))
        )
    replace_in_place = not atomic_ok
    history_path = os.path.join(history_dir, "%s-%s.xz" % (core, timestamp()))
    return {
        "core": core,
        "label": spec["label"],
        "strategy": spec["strategy"],
        "source": new_xz_path,
        "size": size,
        "sha256": digest,
        "old_size": int(old_size),
        "replace_in_place": replace_in_place,
        "history_path": history_path,
        "free_before": free_bytes,
        "free_after": free_bytes + (old_size if replace_in_place else 0) - size,
        "commands": core_swap_commands(
            core, new_xz_sha256=digest, replace_in_place=replace_in_place
        ),
    }


VALID_PROXY_MODES = ("bypass", "explicit", "hybrid", "tun_only")


def verify_status_endpoint(transport, *, token=None, mode=None,
                           expected_driver=None, expected_version=None) -> dict:
    """Query the authenticated `/api/v1/ha/state` endpoint via ROM BusyBox wget.

    The HA token is read from the on-device config.json unless the caller
    supplies it.  In ``bypass`` mode, a healthy console response with
    ``proxy_mode == "bypass"`` and ``safe_mode == False`` is sufficient
    (the proxy core is intentionally stopped, so an empty ``core.version`` is
    normal).  In proxy modes (``hybrid``, ``tun_only``, ``explicit``), the
    proxy core must be running with a non-empty driver and version.
    """
    if not token:
        try:
            cfg = json.loads(transport.get(CONFIG_PATH).decode("utf-8"))
            token = ((cfg.get("auth") or {}).get("ha_token") or "")
        except (SetupError, OSError, ValueError, AttributeError, TypeError,
                NotImplementedError):
            token = ""
    if not token:
        return {"ok": False, "detail": "ha_token is unavailable in " + CONFIG_PATH}
    header = shell_quote("Authorization: Bearer " + token)
    code, out, err = transport.run(
        '%s wget -q -T 5 -O - --header=%s '
        "http://127.0.0.1:9099/api/v1/ha/state 2>/dev/null"
        % (BUSYBOX, header)
    )
    if code != 0 or not out.strip():
        return {"ok": False, "detail": (err or "no response").strip()[:300]}
    try:
        payload = json.loads(out)
    except ValueError:
        return {"ok": False, "detail": "ha/state returned non-JSON"}
    if not isinstance(payload, dict):
        return {"ok": False, "detail": "ha/state returned a non-object"}
    state = payload.get("state") if isinstance(payload.get("state"), dict) else {}
    core = payload.get("core")
    if not isinstance(core, dict):
        core = state.get("core") if isinstance(state.get("core"), dict) else {}
    got_mode = payload.get(
        "proxy_mode",
        payload.get("mode", state.get("proxy_mode", state.get("mode", ""))),
    )
    safe_mode = payload.get("safe_mode", state.get("safe_mode", None))
    driver = core.get("driver", "") or ""
    running = core.get("running")
    version = core.get("version", "") or ""

    def fail(detail: str) -> dict:
        return {
            "ok": False,
            "detail": detail,
            "mode": got_mode,
            "driver": driver,
            "running": running,
            "version": version,
            "safe_mode": bool(safe_mode),
        }

    missing = []
    if not got_mode:
        missing.append("proxy_mode")
    if not isinstance(safe_mode, bool):
        missing.append("safe_mode")
    if got_mode and got_mode not in VALID_PROXY_MODES:
        return fail("ha/state returned unknown mode %r" % got_mode)
    if mode and got_mode and got_mode != mode:
        return fail("ha/state mode %r does not match expected %r" % (got_mode, mode))
    effective_mode = mode or got_mode
    if effective_mode != "bypass":
        if not driver:
            missing.append("core.driver")
        if not isinstance(running, bool):
            missing.append("core.running")
        if not version:
            missing.append("core.version")
    if missing:
        return fail("ha/state is missing %s" % ", ".join(missing))
    if safe_mode:
        return fail("router entered safe_mode")

    if effective_mode == "bypass":
        is_running = bool(running) if isinstance(running, bool) else False
        return {
            "ok": True,
            "version": version,
            "mode": got_mode,
            "driver": driver,
            "running": is_running,
            "safe_mode": False,
            "setup_required": bool(payload.get("setup_required", False)),
            "detail": "mode=bypass driver=%s running=%s safe_mode=False"
                      % (driver or "none", is_running),
        }

    if not running:
        return fail("proxy core %s is not running in mode %s" % (driver, got_mode))
    if expected_driver and driver != expected_driver:
        return fail("core.driver %r does not match expected %r" % (driver, expected_driver))
    if expected_version:
        want_ver = expected_version.strip().lstrip("vV")
        got_ver = version.strip().lstrip("vV")
        if got_ver != want_ver:
            return fail("core.version %r does not match expected %r"
                        % (version, expected_version))
    return {
        "ok": True,
        "version": version,
        "mode": got_mode,
        "driver": driver,
        "running": running,
        "safe_mode": False,
        "setup_required": bool(payload.get("setup_required", False)),
        "detail": "%s %s running=%s safe_mode=False" % (driver, version, running),
    }


# ---------------------------------------------------------------------------
# restore-stock
# ---------------------------------------------------------------------------
STANDARD_TEARDOWN = [
    "/bin/sh %s/stop.sh 2>/dev/null || true" % APP_DIR,
    "%s pkill -f '/Plugin/apps/zteplus/[i]nit\\.sh' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/var/run/zteplus/bin/[z]teplus' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/var/run/zteplus/core/[m]eow-rs' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/var/run/zteplus/core/[m]ihomo-lite' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/var/run/zteplus/bin/[m]eow-rs' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/var/run/zteplus/bin/[m]ihomo-lite' 2>/dev/null || true" % BUSYBOX,
    "%s pkill -f '/Plugin/zteplus/bin' 2>/dev/null || true" % BUSYBOX,
    "if [ -x %s/zteplus-watchdog-cleanup.sh ]; then ZTEPLUS_RUN_DIR=/var/run/zteplus /bin/sh %s/zteplus-watchdog-cleanup.sh; fi"
    % (APP_DIR, APP_DIR),
]


def _purge_chain_command(tool: str, chain: str, *, table: str = "filter",
                         parents: tuple[str, ...] = ("INPUT", "FORWARD", "OUTPUT")) -> str:
    """Shell one-liner that deletes every jump/rule of one firewall chain."""
    return (
        'for parent in %(parents)s; do n=0; while [ "$n" -lt 10 ]; do '
        'line=$(%(tool)s -t %(table)s -S "$parent" 2>/dev/null | %(bb)s grep -F -- "-j %(chain)s" '
        '| %(bb)s head -1); [ -n "$line" ] || break; '
        'args=${line#-A $parent }; %(tool)s -t %(table)s -D "$parent" $args 2>/dev/null || break; '
        "n=$((n+1)); done; done; n=0; while [ \"$n\" -lt 50 ]; do "
        'line=$(%(tool)s -t %(table)s -S %(chain)s 2>/dev/null | %(bb)s grep -F -- "-A %(chain)s " '
        '| %(bb)s head -1); [ -n "$line" ] || break; '
        'args=${line#-A %(chain)s }; %(tool)s -t %(table)s -D %(chain)s $args 2>/dev/null || break; '
        "n=$((n+1)); done; %(tool)s -t %(table)s -F %(chain)s 2>/dev/null || true; "
        "%(tool)s -t %(table)s -X %(chain)s 2>/dev/null || true"
    ) % {"tool": tool, "table": table, "chain": chain, "parents": " ".join(parents), "bb": BUSYBOX}


SIDESTORE_FORWARD_SPECS = (
    "-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
    "-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT",
)

SIDESTORE_CLEANUP = (
    'for spec in "%(spec0)s" "%(spec1)s"; do '
    'n=0; while [ "$n" -lt 10 ]; do '
    'line=$(iptables -t filter -S FORWARD 2>/dev/null | %(bb)s grep -Fx -- "-A FORWARD $spec" | %(bb)s head -1); '
    '[ -n "$line" ] || break; args=${line#-A FORWARD }; '
    'iptables -t filter -D FORWARD $args 2>/dev/null || break; n=$((n+1)); done; done; '
    "ip link del sidestore 2>/dev/null || true"
) % {
    "spec0": SIDESTORE_FORWARD_SPECS[0],
    "spec1": SIDESTORE_FORWARD_SPECS[1],
    "bb": BUSYBOX,
}

IP_RULE_CLEANUP = (
    "if ip rule show 2>/dev/null | %(bb)s grep -qE '^100:.*fwmark 0x0*100000(/0x(ffffffff|0*100000))?.*lookup 1000'; then "
    "ip rule del pref 100 fwmark 0x00100000/0xffffffff lookup 1000 2>/dev/null || true; fi; "
    "if ip route show table 1000 2>/dev/null | %(bb)s grep -q '^default dev tun0'; then "
    "ip route del default dev tun0 table 1000 2>/dev/null || true; fi"
) % {"bb": BUSYBOX}

# Explicit post-stop uninstall cleanup (runs even when the daemon already died).
EXPLICIT_CLEANUP = [
    _purge_chain_command("iptables", "ZTEPLUS_DNS_REDIR", table="nat", parents=("PREROUTING",)),
    _purge_chain_command("iptables", "ZTEPLUS_TCP_REDIR", table="nat", parents=("PREROUTING",)),
    _purge_chain_command("iptables", "ZTEPLUS_UDP_MARK", table="mangle", parents=("PREROUTING",)),
    _purge_chain_command("iptables", "ZTEPLUS_FWD_GUARD", table="filter", parents=("FORWARD",)),
    _purge_chain_command("iptables", "ZTEPLUS_SEC_GUARD", table="filter", parents=("INPUT", "FORWARD", "OUTPUT")),
    _purge_chain_command("iptables", "ZTEPLUS_PAUSED", table="filter", parents=("INPUT", "FORWARD")),
    _purge_chain_command("ip6tables", "ZTEPLUS_SEC_GUARD", table="filter", parents=("INPUT", "FORWARD", "OUTPUT")),
    _purge_chain_command("ip6tables", "ZTEPLUS_IPV6_ALLOW", table="filter", parents=("INPUT", "FORWARD", "OUTPUT")),
    _purge_chain_command("ip6tables", "ZTEPLUS_PAUSED", table="filter", parents=("INPUT", "FORWARD")),
    SIDESTORE_CLEANUP,
    IP_RULE_CLEANUP,
    "umount /var/run/zteplus 2>/dev/null || true",
    'for d in /sys/fs/cgroup/memory/zteplus-*; do [ -d "$d" ] && rmdir "$d" 2>/dev/null || true; done',
    "rm -rf %s %s" % (PKG_DIR, APP_DIR),
]


def plan_restore(record: dict, *, tier="standard", restore_config_bin=False) -> dict:
    """Build the two-tier teardown plan from install-record.json."""
    _validate_install_record(record)
    if tier not in ("standard", "full"):
        raise SetupError("unknown tier %r (standard | full)" % tier)
    steps = []
    steps.append({"step": "stop service", "commands": list(STANDARD_TEARDOWN)})
    steps.append({"step": "explicit cleanup (firewall/tmpfs/cgroup/dirs)",
                  "commands": list(EXPLICIT_CLEANUP)})
    steps.append({
        "step": "remove PluginInfo row",
        "action": "delr-plugininfo",
        "only_if_created": True,
    })
    steps.append({"step": "health_check", "commands": []})

    full_steps = []
    ssh = record.get("ssh") or record.get("ssh32") or {}
    if record.get("upgrade_switches", {}).get("modified"):
        commands = []
        for table, row, field, value in record["upgrade_switches"].get("original", []):
            commands.append("sendcmd 1 DB set %s %s %s %s" % (table, row, field, value))
        if commands:
            commands.append("sendcmd 1 DB save && sync")
            full_steps.append({"step": "restore silent-upgrade switches", "commands": commands})
    if restore_config_bin:
        backup = (record.get("backup_dir") or "").rstrip("/\\")
        config_bin_path = (backup + "/config.bin") if backup else "config.bin"
        full_steps.append({
            "step": "restore stock config.bin (explicitly requested)",
            "commands": [],
            "config_bin": config_bin_path,
            "note": "Upload %s through the stock Web UI (系统 → 备份配置 → 恢复用户配置)."
                    % config_bin_path,
            "manual": True,
        })
    if ssh.get("installer_created_dir"):
        full_steps.append({"step": "remove installer-created ssh32 dir",
                           "commands": ["rm -rf %s %s" % (SSH32_DIR, SSH32_APP_DIR)],
                           "rescue": True})
    if ssh.get("installer_created_row"):
        full_steps.append({"step": "remove installer-created ssh32 PluginInfo row",
                           "action": "delr-ssh", "only_if_created": True,
                           "rescue": True})
    if record.get("telnet", {}).get("was_enabled") is False:
        full_steps.append({
            "step": "close newly enabled plaintext Telnet (LAST rescue exit)",
            "commands": ["sendcmd 1 DB set TelnetCfg 0 TS_Enable 0",
                         "sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0",
                         "sendcmd 1 DB set TelnetCfg 0 Lan_Enable 0",
                         "sendcmd 1 DB save && sync",
                         "%s killall telnetd 2>/dev/null || true" % BUSYBOX],
            "last": True,
        })
    return {
        "tier": tier,
        "steps": steps,
        "full_steps": full_steps,
        "preserve": ["SSH (standard tier)", "Wi-Fi / WAN settings", "stock uu / wanchen rows"],
    }


SIDESTORE_VERIFY_RE = (
    r"ZTEPLUS_|-A FORWARD "
    r"(-d 10\.7\.0\.1/32 -i br0 -o sidestore|-s 10\.7\.0\.1/32 -i sidestore -o br0) "
    r"-j ACCEPT"
)


def verify_restore_clean(transport) -> dict:
    """Read-only residue check run before the last rescue entry is removed."""
    out = transport.must(
        'echo sec_guard=$( (iptables -t nat -S 2>/dev/null; iptables -t mangle -S 2>/dev/null; '
        'iptables -S 2>/dev/null) | %s grep -Ec "%s" ); '
        'echo ipv6=$(ip6tables -S 2>/dev/null | %s grep -Ec "ZTEPLUS_"); '
        "echo pkg=$([ -e %s ] && echo 1 || echo 0); "
        "echo app=$([ -e %s ] && echo 1 || echo 0); "
        'echo mount=$(mount 2>/dev/null | %s grep -c " /var/run/zteplus "); '
        "echo cgroup=$(ls -d /sys/fs/cgroup/memory/zteplus-* 2>/dev/null | %s wc -l)"
        % (BUSYBOX, SIDESTORE_VERIFY_RE, BUSYBOX, PKG_DIR, APP_DIR, BUSYBOX, BUSYBOX),
        timeout=120,
    )
    facts = {}
    for line in out.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            facts[key.strip()] = value.strip()
    residue = {k: v for k, v in facts.items() if v not in ("0", "")}
    return {"ok": not residue, "facts": facts, "residue": residue}


def _delete_live_plugininfo(transport, plugin_id: str) -> bool:
    row = resolve_plugininfo_row(
        transport, plugin_id, expected_startcmd=expected_start_cmd(plugin_id)
    )
    if row is None:
        return False
    transport.must("sendcmd 1 DB delr PluginInfo %d" % row["row"], timeout=120)
    transport.must("sendcmd 1 DB save && sync", timeout=120)
    return True


def execute_restore(transport, record, plan, *, dry_run=False, health_check=None,
                    verify_clean=None) -> dict:
    _validate_install_record(record)
    executed = []
    pending_manual = []
    if dry_run:
        return {"dry_run": True, "executed": [], "pending_manual": [], "plan": plan}

    def run_step(step):
        if step.get("manual"):
            entry = {
                "step": step["step"],
                "note": step.get("note", ""),
            }
            if step.get("config_bin"):
                entry["config_bin"] = step["config_bin"]
            pending_manual.append(entry)
            return
        action = step.get("action")
        if action == "delr-plugininfo":
            if not record.get("plugininfo_created"):
                return
            _delete_live_plugininfo(transport, record.get("plugininfo_id", "zteplus"))
        elif action == "delr-ssh":
            ssh = record.get("ssh") or {}
            if not ssh.get("installer_created_row"):
                return
            _delete_live_plugininfo(transport, "ssh32")
        for command in step.get("commands", []):
            transport.must(command, timeout=120)
        executed.append(step["step"])

    for step in plan["steps"]:
        if step.get("only_if_created") and not record.get("plugininfo_created"):
            continue
        run_step(step)
    if plan["tier"] == "full":
        for step in plan["full_steps"]:
            if (step.get("last") or step.get("rescue")) and verify_clean is not None:
                result = verify_clean(transport)
                if not result["ok"]:
                    raise SetupError(
                        "residue detected before removing a rescue entry: %s"
                        % json.dumps(result.get("residue", {}), ensure_ascii=False)
                    )
            run_step(step)
    if health_check is not None:
        health_check(transport)
    return {"dry_run": False, "executed": executed, "pending_manual": pending_manual}


# ---------------------------------------------------------------------------
# CLI flows
# ---------------------------------------------------------------------------
class Console:
    """Tiny stdout/stderr wrapper so tests can capture the plan output."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stdout

    def info(self, message=""):
        print(message, file=self.stream)

    def warn(self, message):
        print("WARN: " + message, file=self.stream)

    def error(self, message):
        print("ERROR: " + message, file=sys.stderr)


def open_transport(args) -> RouterTransport:
    """Open the best transport available for the requested flow."""
    if getattr(args, "telnet_password", "") or getattr(args, "transport", "") == "telnet":
        password = args.telnet_password
        if not password:
            raise SetupError("--telnet-password is required for the Telnet transport")
        return TelnetTransport(args.host, password, port=getattr(args, "telnet_port", TELNET_PORT))
    key = getattr(args, "ssh_key", "") or os.path.join(ROOT, "keys", "zteplus_ed25519")
    return SSHTransport(
        args.host, getattr(args, "ssh_user", "root"), key,
        bind_addr=getattr(args, "bind_addr", "") or "",
        port=getattr(args, "ssh_port", 22),
    )


def cmd_preflight(args, console, transport=None) -> int:
    transport = transport or open_transport(args)
    try:
        facts = collect_preflight(transport, core=args.core)
    finally:
        transport.close()
    console.info(render_preflight(facts))
    if args.json:
        console.info(json.dumps(facts, indent=2, ensure_ascii=False))
    return 0 if facts["ok"] else 1


def cmd_gen_telnet_cfg(args, console) -> int:
    result = gen_telnet_cfg(
        args.config_bin, args.out,
        password=args.telnet_password or None,
        disable=args.disable,
        log=console.info,
    )
    if result["telnet_password"]:
        console.info("generated Telnet password: %s" % result["telnet_password"])
        console.info("  (store it safely; it is printed only once)")
    console.info("round-trip: OK (re-encoded container decodes to identical XML)")
    console.info("import %s via the stock Web UI: 系统 → 备份配置 → 恢复用户配置" % result["out"])
    return 0


def _upload_tree(transport, local_root: str, remote_root: str) -> list[str]:
    """Recursively upload ``local_root`` to ``remote_root``.

    Every remote parent is created explicitly with ``mkdir -p`` so nested
    assets (``dbd/authorized_keys``, panel subdirectories) are never skipped.
    """
    uploaded = []
    for base, _dirs, names in os.walk(local_root):
        rel_dir = os.path.relpath(base, local_root)
        for name in sorted(names):
            local = os.path.join(base, name)
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            remote = remote_root + "/" + rel.replace(os.sep, "/")
            parent = posixpath.dirname(remote)
            transport.must("mkdir -p %s" % shell_quote(parent))
            transport.put(local, remote)
            uploaded.append(remote)
    return uploaded


def cmd_bootstrap_ssh(args, console, transport=None) -> int:
    """Deploy independent /Plugin/apps/ssh32 with a fresh per-user key."""
    transport = transport or open_transport(args)
    try:
        rows = plugininfo_rows(transport)
        existing_row = None
        for row in rows:
            if row.get("ID") in ("ssh32",) or row.get("Name") in ("ssh32",):
                existing_row = row
                break
        existing_dir = transport.exists(SSH32_DIR)

        key_info = generate_ssh_keypair(args.key_out, comment="zteplus-%s" % args.host)
        console.info("generated new Ed25519 key: %s (%s)" % (
            key_info["private_key"], key_info["generator"]))
        console.info("  public key: %s" % key_info["public_key"])

        if args.dry_run:
            console.info("dry-run: would deploy %s and %s" % (SSH32_DIR, SSH32_APP_DIR))
            console.info("dry-run: would register PluginInfo row for ssh32")
            return 0

        # 1) Back up any pre-existing /Plugin/ssh32 in tmpfs so a failed probe
        #    cannot leave a previously working rescue service broken.
        backup_ssh = "/tmp/zteplus-ssh32.prev"
        if existing_dir:
            transport.must("rm -rf %s && cp -a %s %s" % (backup_ssh, SSH32_DIR, backup_ssh))
        # upload the runtime tree and the PluginInfo wrappers separately.
        with tempfile.TemporaryDirectory() as tmp:
            runtime, app = _stage_ssh32(tmp, key_info["public_key"])
            _upload_tree(transport, runtime, SSH32_DIR)
            _upload_tree(transport, app, SSH32_APP_DIR)
        transport.must(
            "chmod 0700 %s %s/dbd; "
            "chmod 0600 %s/dbd/authorized_keys; "
            "chmod 0755 %s/dropbear %s/*.sh %s/*.sh"
            % (SSH32_DIR, SSH32_DIR, SSH32_DIR, SSH32_DIR, SSH32_DIR, SSH32_APP_DIR)
        )

        # 2) start the real runtime script and probe BEFORE touching Telnet.
        transport.must("/bin/sh %s/start.sh 2>&1 | %s tail -n 5"
                       % (SSH32_DIR, BUSYBOX))
        probe = probe_ssh(
            transport, key_info["private_key"], args.host,
            user=getattr(args, "ssh_user", "root") or "root",
            port=getattr(args, "ssh_port", 22),
            bind_addr=getattr(args, "bind_addr", "") or "",
        )
        console.info("ssh probe: %s" % ("OK" if probe["ok"] else "FAILED (%s)" % probe["detail"]))
        if existing_dir:
            if not probe["ok"] and not args.allow_unverified:
                transport.run("rm -rf %s && mv %s %s" % (SSH32_DIR, backup_ssh, SSH32_DIR))
            else:
                transport.run("rm -rf %s" % backup_ssh)

        row_info = {"row": None, "created": False, "plugininfo_id": "ssh32"}
        switch_info = {"modified": False, "original": []}
        if probe["ok"] or args.allow_unverified:
            # 3) register the PluginInfo row (only if this installer created it)
            if existing_row is None:
                row_info = register_plugininfo(transport, "ssh32")
                console.info("registered PluginInfo row %s for ssh32" % row_info["row"])
            else:
                console.info("ssh32 PluginInfo row already exists (row %s); left untouched"
                             % existing_row["row"])
            # 4) optionally lock the silent-upgrade switches
            if args.lock_upgrade:
                switch_info = lock_upgrade_switches(transport)
                console.info("locked %d silent-upgrade switches" % len(switch_info["original"]))

        # 5) disable plaintext Telnet ONLY after a verified key login.
        telnet_state = {"modified": False, "was_enabled": True}
        if not probe["ok"]:
            console.warn("SSH probe failed: plaintext Telnet left untouched and any "
                         "pre-existing /Plugin/ssh32 kept in place")
        elif not args.keep_telnet:
            transport.must("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0 2>/dev/null || true")
            transport.must("sendcmd 1 DB set TelnetCfg 0 Wan_Enable 0 2>/dev/null || true")
            transport.must("sendcmd 1 DB save && sync")
            telnet_state = {"modified": True, "was_enabled": False}
            console.info("plaintext Telnet disabled (use --keep-telnet to keep it for debugging)")

        record = {
            "schema_version": 1,
            "product": "zteplus",
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "host": args.host,
            "created_paths": [SSH32_DIR, SSH32_APP_DIR] if not existing_dir else [SSH32_APP_DIR],
            "plugininfo_id": "ssh32",
            "plugininfo_row": row_info.get("row"),
            "plugininfo_created": bool(row_info.get("created")),
            "ssh": {
                "key": key_info["private_key"],
                "public_key": key_info["public_key"],
                "generator": key_info["generator"],
                "plugininfo_row": row_info.get("row"),
                "plugininfo_created": bool(row_info.get("created")),
                "installer_created_dir": not existing_dir,
                "installer_created_row": bool(row_info.get("created")),
                "pre_existing_dir": existing_dir,
                "pre_existing_row": existing_row is not None,
            },
            "telnet": telnet_state,
            "upgrade_switches": switch_info,
            "probe": probe,
        }
        if args.record:
            write_install_record(args.record, record)
            console.info("wrote %s" % args.record)
        if not probe["ok"] and not args.allow_unverified:
            console.error("SSH login probe failed; re-run with --allow-unverified to keep the deployment")
            return 1
        return 0
    finally:
        transport.close()


def _stage_ssh32(tmpdir: str, public_key: str) -> tuple[str, str]:
    """Materialise the ssh32 runtime tree and the PluginInfo wrappers.

    Returns ``(runtime, app)``:

    * ``runtime`` is uploaded to ``/Plugin/ssh32/`` and keeps the *real*
      ``deploy/ssh32/start.sh``, ``stop.sh``, ``dropbear``, loader/libs and
      ``dbd/authorized_keys``.  It must never contain a self-execing wrapper.
    * ``app`` is uploaded to ``/Plugin/apps/ssh32/`` and contains only the
      PluginInfo ``control``/``start.sh``/``stop.sh`` wrappers, which exec the
      runtime scripts in ``/Plugin/ssh32/``.

    `deploy/` is gitignored (it holds device-specific binaries), so a fresh
    checkout will not have it.  When the dropbear tree is missing we fail loudly
    rather than deploying an `ssh32` directory that cannot possibly serve SSH.
    """
    src = os.path.join(ROOT, "deploy", "ssh32")
    runtime = os.path.join(tmpdir, "runtime")
    app = os.path.join(tmpdir, "app")
    os.makedirs(runtime, exist_ok=True)
    os.makedirs(app, exist_ok=True)
    dropbear = os.path.join(src, "dropbear")
    if not os.path.isfile(dropbear):
        raise SetupError(
            "the dropbear runtime tree is missing: %s/dropbear\n"
            "  `deploy/` is not committed to the repository.  Copy the aarch64 "
            "dropbear build (dropbear + its libc/lib*.so + start.sh + stop.sh) into "
            "deploy/ssh32/ first, or run bootstrap-ssh on a machine that already has it."
            % src
        )
    for base, _dirs, names in os.walk(src):
        rel_dir = os.path.relpath(base, src)
        for name in names:
            if rel_dir == "." and name == "control":
                continue
            src_path = os.path.join(base, name)
            rel_path = name if rel_dir == "." else os.path.join(rel_dir, name)
            dest = os.path.join(runtime, rel_path)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            shutil.copy2(src_path, dest)
    # A minimal authorized_keys with only this user's key.
    os.makedirs(os.path.join(runtime, "dbd"), exist_ok=True)
    with open(os.path.join(runtime, "dbd", "authorized_keys"), "w", encoding="utf-8") as fh:
        fh.write(authorized_keys_line(public_key) + "\n")
    # PluginInfo wrappers (4B8 StartMode=1 host namespace).
    with open(os.path.join(app, "control"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("Package: ssh32\nVersion: 1.0.0\nVendor: Local\n"
                 "Architecture: all\nStartMode: 1\n"
                 "StartCMD: /apps/apps/ssh32/start.sh\nStopCMD: /apps/apps/ssh32/stop.sh\n")
    with open(os.path.join(app, "start.sh"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("#!/bin/sh\n"
                 "export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
                 "exec /bin/sh /Plugin/ssh32/start.sh\n")
    with open(os.path.join(app, "stop.sh"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("#!/bin/sh\n"
                 "export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
                 "exec /bin/sh /Plugin/ssh32/stop.sh\n")
    return runtime, app


def lock_upgrade_switches(transport) -> dict:
    """Close the four silent-upgrade switches, recording the originals."""
    original = []
    for table, row, field, value in UPGRADE_SWITCHES:
        code, out, _ = transport.run(
            "sendcmd 1 DB p %s 2>/dev/null | grep -A0 'name=\"%s\"'" % (table, field))
        match = re.search(r'val="([^"]*)"', out or "")
        before = match.group(1) if match else ""
        original.append([table, row, field, before])
        transport.must("sendcmd 1 DB set %s %d %s %s" % (table, row, field, value))
    transport.must("sendcmd 1 DB save && sync")
    return {"modified": True, "original": original}


def probe_ssh(transport, key_path: str, host: str, *, user: str = "root",
              port: int = 22, bind_addr: str = "") -> dict:
    """Verify that the freshly deployed key can log in."""
    if not os.path.isfile(key_path):
        return {"ok": False, "detail": "private key missing"}
    cmd = ["ssh"]
    if bind_addr:
        cmd.extend(["-b", bind_addr])
    cmd.extend([
        "-i", key_path, "-o", "StrictHostKeyChecking=accept-new",
        "-o", "UserKnownHostsFile=/dev/null", "-o", "IdentitiesOnly=yes",
        "-o", "BatchMode=yes", "-o", "ConnectTimeout=8",
        "-p", str(port), "%s@%s" % (user, host), "id -u",
    ])
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if proc.returncode == 0 and proc.stdout.strip() == "0":
        return {"ok": True, "detail": "uid 0"}
    return {"ok": False, "detail": (proc.stderr or proc.stdout).strip()[:300]}


def wait_status_endpoint(transport, *, token=None, mode=None,
                         expected_driver=None, expected_version=None,
                         timeout=30, interval=0.5) -> dict:
    """Poll `/api/v1/ha/state` until the console answers or the deadline passes."""
    deadline = time.monotonic() + max(float(timeout), 0.0)
    last = {"ok": False, "detail": "no probe performed"}
    kwargs = {"token": token}
    if mode is not None:
        kwargs["mode"] = mode
    if expected_driver is not None:
        kwargs["expected_driver"] = expected_driver
    if expected_version is not None:
        kwargs["expected_version"] = expected_version
    while True:
        last = verify_status_endpoint(transport, **kwargs)
        if last.get("ok") or time.monotonic() >= deadline:
            return last
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return last
        time.sleep(min(max(float(interval), 0.0), remaining))


def cmd_install(args, console, transport=None) -> int:
    """Cold backup -> verify -> budget -> upload -> config -> PluginInfo -> record."""
    transport = transport or open_transport(args)
    staging = None
    try:
        free = transport.df_bytes("/Plugin")
        ca_bundle = getattr(args, "ca_bundle", "")
        ca_bytes = validate_ca_bundle(ca_bundle) if ca_bundle else 0
        if args.dry_run:
            panel_bytes = None
            if args.panel:
                staging = tempfile.mkdtemp(prefix="zteplus-stage-")
                try:
                    pairs = _expand_panel(args.panel, PANEL_DIR, staging)
                    panel_bytes = _panel_total_bytes(pairs)
                finally:
                    _cleanup_staging(staging)
                    staging = None
            daemon_bytes = (
                os.path.getsize(args.daemon)
                if args.daemon and os.path.isfile(args.daemon)
                else None
            )
            core_bytes = (
                os.path.getsize(args.core_xz)
                if args.core_xz and os.path.isfile(args.core_xz)
                else None
            )
            staging_bytes = (
                STAGING_HEADROOM_BYTES
                if (daemon_bytes is not None or core_bytes is not None)
                else 0
            )
            plan = budget_plan(
                args.core, free, include_ssh=args.include_ssh,
                panel_bytes=panel_bytes, ca_bytes=ca_bytes,
                daemon_bytes=daemon_bytes, core_bytes=core_bytes,
                staging_bytes=staging_bytes,
            )
            files = install_plan(
                core=args.core, panel_source=args.panel, ca_bundle=ca_bundle,
                include_china_ip_rules=not getattr(args, "skip_china_ip_rules", False),
            )
            console.info(render_install_plan(files, plan))
            console.info("")
            console.info("dry-run: no remote writes performed")
            return 0 if plan["ok"] else 1

        staging = tempfile.mkdtemp(prefix="zteplus-stage-")
        bootstrap = None
        if getattr(args, "bootstrap_record", ""):
            bootstrap = load_install_record(args.bootstrap_record)
            console.info("merging bootstrap record: %s" % args.bootstrap_record)
        uploads = _collect_uploads(args, console, staging)
        plan = _actual_upload_budget(
            args.core, free, uploads,
            include_ssh=args.include_ssh, ca_bytes=ca_bytes,
        )
        if not plan["ok"]:
            raise SetupError("insufficient /Plugin space:\n" + render_budget(plan))

        # Step 1: cold stock backup + mandatory verification.  Only the parent
        # directory is created: backup.py refuses an existing destination.
        backup_dir = os.path.join(args.backup_root, "%s-stock" % timestamp())
        run_stock_backup(args, backup_dir, console)

        # Step 2: prepare and upload packages.
        record_paths = []
        transport.must("mkdir -p %s %s %s %s %s %s %s %s"
                       % (PKG_DIR, BIN_DIR, CORE_DIR, PANEL_DIR, CONFIG_DIR,
                          RULES_DIR, PLUGINS_DIR, APP_DIR))
        for local, remote, digest in uploads:
            transport.put(local, remote)
            _verify_remote_sha256(transport, remote, digest)
            record_paths.append(remote)
            console.info("uploaded %s (%s)" % (remote, digest[:12]))
        transport.must(
            "chmod 0755 %s/init.sh %s/zteplus-watchdog-cleanup.sh %s/start.sh %s/stop.sh"
            % (APP_DIR, APP_DIR, APP_DIR, APP_DIR)
        )

        # Step 3: config.json (auto-adapt model_name / memory_limit_mb=0 auto
        # scaling when boardtype identifies SR7410 / BE7200 Pro+, matching Go).
        boardtype = read_remote_text(transport, "/proc/capability/boardtype").strip()
        detected_profile = zte_cfg.profile_by_board_or_model("", boardtype) if boardtype else None
        model_name = detected_profile["model"] if detected_profile else None
        mem_limit_mb = 0 if (detected_profile and detected_profile["id"] == "sr7410") else None
        config = build_config(core=args.core, mode=args.mode,
                              trusted_keys=args.trusted_cpk_key or [],
                              allow_unsigned=args.allow_unsigned_plugins,
                              model_name=model_name,
                              memory_limit_mb=mem_limit_mb)
        validate_config(config)
        if args.allow_unsigned_plugins:
            console.warn("--allow-unsigned-plugins is set: .cpk signature enforcement is OFF "
                         "(development only)")
        with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as fh:
            fh.write(config_json(config))
            config_local = fh.name
        try:
            transport.put(config_local, CONFIG_PATH)
        finally:
            os.unlink(config_local)
        record_paths.append(CONFIG_PATH)

        # Step 4: PluginInfo row
        row_info = register_plugininfo(transport, "zteplus")
        console.info("PluginInfo row: %s (%s)"
                     % (row_info["row"], "created" if row_info["created"] else "existing"))

        # Step 5: start detached and verify console readiness.
        transport.must("%s nohup /bin/sh %s/start.sh </dev/null >/dev/null 2>&1 &" % (BUSYBOX, APP_DIR))
        status = wait_status_endpoint(
            transport,
            token=config["auth"]["ha_token"],
            mode=args.mode,
        )
        if not status["ok"]:
            raise SetupError("zteplus did not become ready: %s"
                             % status.get("detail", "unknown status"))
        console.info("console ready: %s" % status.get("detail", "OK"))

        # Step 6: install record, preserving a bootstrap-ssh record when given.
        ssh_state = (bootstrap or {}).get("ssh") or {
            "installer_created_dir": False, "installer_created_row": False,
            "plugininfo_row": None, "pre_existing_dir": False, "pre_existing_row": False,
        }
        telnet_state = (bootstrap or {}).get("telnet") or {
            "modified": False, "was_enabled": True,
        }
        switches = (bootstrap or {}).get("upgrade_switches") or {
            "modified": False, "original": [],
        }
        if bootstrap:
            record_paths = list(bootstrap.get("created_paths", [])) + record_paths
        record = new_install_record(
            host=args.host, firmware=args.firmware or FIRMWARE_BASELINE,
            core=args.core, mode=args.mode, bind_addr=args.bind_addr,
            backup_dir=backup_dir, created_paths=record_paths,
            plugininfo_row=row_info["row"],
            plugininfo_id="zteplus",
            plugininfo_created=bool(row_info["created"]),
            ssh_state=ssh_state,
            telnet_modified=telnet_state,
            upgrade_switches_modified=switches,
            trusted_keys=args.trusted_cpk_key or [], panel_source=args.panel,
        )
        record_local = os.path.join(backup_dir, RECORD_NAME)
        write_install_record(record_local, record)
        console.info("install record: %s" % record_local)
        console.info("")
        console.info("next steps:")
        console.info("  1. open http://%s:9099/ and complete the setup wizard" % args.host)
        console.info("  2. run `python tools/zteplus_setup.py preflight` to confirm the result")
        return 0
    finally:
        if staging:
            _cleanup_staging(staging)
        transport.close()


def _redact(text: str, *secrets: str) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "***")
    return text


def run_stock_backup(args, backup_dir: str, console) -> None:
    """Run tools/backup.py and the mandatory full verification.

    The destination directory is deliberately *not* pre-created: backup.py
    refuses to overwrite an existing backup, so creating it here would always
    abort the install.  Only the parent directory is ensured, and the Web
    password is passed through the child environment (ROUTER_PW), never on the
    command line or in logs.
    """
    if getattr(args, "skip_backup", False):
        console.warn("--skip-backup set: stock backup skipped (not recommended)")
        return
    backup_script = os.path.join(HERE, "backup.py")
    verify_script = os.path.join(HERE, "verify_backup.py")
    if not os.path.isfile(backup_script) or not os.path.isfile(verify_script):
        raise SetupError("tools/backup.py or tools/verify_backup.py is missing")
    if os.path.exists(backup_dir):
        raise SetupError("refusing to reuse an existing backup dir: %s" % backup_dir)
    parent = os.path.dirname(os.path.abspath(backup_dir))
    os.makedirs(parent, exist_ok=True)

    ssh_user = getattr(args, "ssh_user", "") or "root"
    bind_addr = getattr(args, "bind_addr", "") or ""
    ssh_key = getattr(args, "ssh_key", "") or ""
    ssh_port = int(getattr(args, "ssh_port", 22) or 22)
    password = getattr(args, "web_password", "") or ""

    def device_args():
        result = ["--ssh-user", ssh_user, "--ssh-port", str(ssh_port)]
        if bind_addr:
            result += ["--bind-addr", bind_addr]
        if ssh_key:
            result += ["--ssh-key", ssh_key]
        return result

    cmd = [sys.executable, backup_script, "--host", args.host,
           "--out", parent, "--label", os.path.basename(backup_dir)]
    cmd += device_args()
    env = dict(os.environ)
    if password:
        env["ROUTER_PW"] = password
    console.info("running cold stock backup: %s" % " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=900, env=env)
    if proc.returncode != 0:
        detail = _redact((proc.stderr or proc.stdout or "")[-1500:], password)
        raise SetupError("stock backup failed:\n%s" % detail)

    verify = [sys.executable, verify_script, "--dir", backup_dir, "--mode", "full"]
    verify += device_args()
    console.info("verifying backup: %s" % " ".join(verify))
    proc = subprocess.run(verify, capture_output=True, text=True, timeout=600, env=env)
    if proc.returncode != 0:
        detail = _redact((proc.stdout or proc.stderr or "")[-2000:], password)
        raise SetupError("backup verification failed (aborting install):\n%s" % detail)


def _stage_app_wrappers(tmpdir: str) -> str:
    """Materialise the `/Plugin/apps/zteplus/` PluginInfo wrappers.

    Mirrors the 4B8 independent PluginInfo pattern: `PluginInfo.StartCMD` points at
    `/apps/apps/zteplus/start.sh`, which execs the real `init.sh` in the host
    mount namespace (StartMode=1).
    """
    out = os.path.join(tmpdir, "app")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "control"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write("Package: zteplus\nVersion: 1.0.0\nVendor: zteplus\n"
                 "Architecture: all\nStartMode: 1\n"
                 "StartCMD: /apps/apps/zteplus/start.sh\n"
                 "StopCMD: /apps/apps/zteplus/stop.sh\n")
    with open(os.path.join(out, "start.sh"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            "#!/bin/sh\n"
            "# 4B8 PluginInfo autostart wrapper for /Plugin/apps/zteplus\n"
            "export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
            "APP_DIR=/Plugin/apps/zteplus\n"
            "[ -d /var/log ] || mkdir -p /var/log\n"
            'echo "[$(date)] zteplus-wrapper: invoked pid=$$ '
            'ppid=$PPID mnt=$(readlink /proc/self/ns/mnt 2>/dev/null)" '
            '>> /var/log/zteplus-boot.log\n'
            'exec /bin/sh "$APP_DIR/init.sh"\n'
        )
    with open(os.path.join(out, "stop.sh"), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            "#!/bin/sh\n"
            "# 4B8 PluginInfo stop wrapper for /Plugin/apps/zteplus\n"
            "export PATH=/sbin:/bin:/usr/sbin:/usr/bin\n"
            "APP_DIR=/Plugin/apps/zteplus\n"
            "BUSYBOX=/lxc/lxclower/bin/busybox\n"
            'if [ -x "$APP_DIR/zteplus-watchdog-cleanup.sh" ]; then\n'
            '  /bin/sh "$APP_DIR/zteplus-watchdog-cleanup.sh"\n'
            "fi\n"
            '"$BUSYBOX" pkill -f \'/var/run/zteplus/bin/zteplus\' '
            "2>/dev/null || true\n"
            "exit 0\n"
        )
    return out


def validate_ca_bundle(path: str) -> int:
    import ssl
    with open(path, "rb") as fh:
        data = fh.read(512 * 1024 + 1)
    if len(data) > 512 * 1024 or b"PRIVATE KEY" in data:
        raise SetupError("expected a public PEM CA bundle up to 512 KiB")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.load_verify_locations(cadata=data.decode("ascii"))
    except (ValueError, ssl.SSLError) as exc:
        raise SetupError("invalid PEM CA bundle") from exc
    if not ctx.cert_store_stats()["x509_ca"]:
        raise SetupError("no CA certificates found")
    return len(data)


def _collect_uploads(args, console, staging_root: str | None = None) -> list[tuple[str, str, str]]:
    """Resolve local artifacts to (local, remote, sha256) triples.

    `staging_root` must stay alive until the uploads finish: the PluginInfo
    wrappers are generated into it.  When omitted a temp dir is created and the
    caller is responsible for calling `_cleanup_staging`.
    """
    if staging_root is None:
        staging_root = tempfile.mkdtemp(prefix="zteplus-stage-")
    uploads = []
    for local, remote in (
        (args.daemon, BIN_DIR + "/zteplus.xz"),
        (args.core_xz, CORE_DIR + "/" + core_spec(args.core)["xz"]),
        (os.path.join(ROOT, "src", "zteplus", "scripts", "init.sh"),
         APP_DIR + "/init.sh"),
        (os.path.join(ROOT, "src", "zteplus", "scripts", "zteplus-watchdog-cleanup.sh"),
         APP_DIR + "/zteplus-watchdog-cleanup.sh"),
    ):
        if not local or not os.path.isfile(local):
            raise SetupError(
                "required artifact is missing: %s (pass --daemon/--core-xz)"
                % (local or "<empty>")
            )
        uploads.append((local, remote, sha256_file(local)))
    # PluginInfo wrappers (control / start.sh / stop.sh), generated locally so
    # they never drift from the row that references them.
    app_dir = _stage_app_wrappers(staging_root)
    for name in ("control", "start.sh", "stop.sh"):
        local = os.path.join(app_dir, name)
        uploads.append((local, APP_DIR + "/" + name, sha256_file(local)))
    # SHA-256 sidecars: init.sh verifies both packages before executing them
    # (`$PKG_DIR/bin/zteplus.xz.sha256`, `$PKG_DIR/core/<core>.xz.sha256`).
    sidecar_dir = os.path.join(staging_root, "sidecars")
    os.makedirs(sidecar_dir, exist_ok=True)
    for local, remote in ((args.daemon, BIN_DIR + "/zteplus.xz"),
                          (args.core_xz, CORE_DIR + "/" + core_spec(args.core)["xz"])):
        digest = sha256_file(local)
        sidecar = os.path.join(sidecar_dir, os.path.basename(remote) + ".sha256")
        with open(sidecar, "w", encoding="ascii", newline="\n") as fh:
            fh.write("%s  %s\n" % (digest, os.path.basename(remote)))
        uploads.append((sidecar, remote + ".sha256", sha256_file(sidecar)))
    if args.panel:
        for local, remote in _expand_panel(args.panel, PANEL_DIR, staging_root):
            uploads.append((local, remote, sha256_file(local)))
    # A readable starter adblock list so the default config never points at a
    # missing file (header comments only; well below the 512-byte target).
    rules_dir = os.path.join(staging_root, "rules")
    os.makedirs(rules_dir, exist_ok=True)
    starter = os.path.join(rules_dir, "ads.txt")
    with open(starter, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(STARTER_ADS_TXT)
    uploads.append((starter, RULES_DIR + "/ads.txt", sha256_file(starter)))
    if not getattr(args, "skip_china_ip_rules", False):
        staged_china_rules = os.path.join(rules_dir, "china-ip.mrs")
        stage_china_ip_rules(staged_china_rules, getattr(args, "china_ip_rules", ""))
        uploads.append((staged_china_rules, CHINA_IP_RULES_PATH, sha256_file(staged_china_rules)))
    if getattr(args, "ca_bundle", ""):
        uploads.append((args.ca_bundle, CONFIG_DIR + "/ca-certificates.crt", sha256_file(args.ca_bundle)))
    return uploads


def _cleanup_staging(path: str) -> None:
    shutil.rmtree(path, ignore_errors=True)


def _panel_total_bytes(pairs) -> int:
    total = 0
    for local, _remote in pairs:
        try:
            total += os.path.getsize(local)
        except OSError:
            continue
    return total


def _expand_panel(source: str, remote_root: str, workdir: str | None = None) -> list[tuple[str, str]]:
    """Accept either a pre-gzipped directory or a `zashboard-*.zip` archive.

    Extraction always happens under ``workdir`` when one is supplied, so the
    caller's staging cleanup removes it and no ``zteplus-panel-*`` temp directory
    is leaked.
    """
    out = []
    if os.path.isdir(source):
        for base, _dirs, names in os.walk(source):
            for name in names:
                local = os.path.join(base, name)
                rel = os.path.relpath(local, source).replace(os.sep, "/")
                out.append((local, remote_root + "/" + rel))
        return out
    if os.path.isfile(source) and source.lower().endswith(".zip"):
        import zipfile
        if workdir:
            tmp = os.path.join(workdir, "panel")
            os.makedirs(tmp, exist_ok=True)
        else:
            tmp = tempfile.mkdtemp(prefix="zteplus-panel-")
        with zipfile.ZipFile(source) as zf:
            zf.extractall(tmp)
        return _expand_panel(tmp, remote_root)
    raise SetupError("panel source must be a directory or a .zip archive: %s" % source)


def _verify_remote_sha256(transport, remote_path: str, expected: str) -> None:
    out = transport.must(
        "%s sha256sum %s 2>/dev/null | %s awk '{print $1}'"
        % (BUSYBOX, shell_quote(remote_path), BUSYBOX)
    )
    got = out.strip().splitlines()[-1] if out.strip() else ""
    if got.lower() != expected.lower():
        raise SetupError("sha256 mismatch for %s: got %s want %s"
                         % (remote_path, got, expected))


def _write_core_metadata(path: str, digest: str) -> None:
    with open(path + ".sha256", "w", encoding="ascii", newline="\n") as fh:
        fh.write("%s  %s\n" % (digest, os.path.basename(path)))


def cmd_upgrade_core(args, console, transport=None) -> int:
    transport = transport or open_transport(args)
    try:
        free = transport.df_bytes("/Plugin")
        history = os.path.join(args.backup_root, "core-history")
        target = CORE_DIR + "/" + core_spec(args.core)["xz"]
        old_size = remote_file_size(transport, target)
        plan = plan_core_upgrade(
            core=args.core, new_xz_path=args.new_xz,
            history_dir=history, free_bytes=free, old_size=old_size,
        )
        console.info("core upgrade plan:")
        console.info("  core       %s" % plan["label"])
        console.info("  strategy   %s%s" % (
            plan["strategy"], " (replace-in-place)" if plan["replace_in_place"] else ""))
        console.info("  package    %s  sha256=%s" % (human_bytes(plan["size"]), plan["sha256"]))
        console.info("  history    %s" % plan["history_path"])
        if args.dry_run:
            console.info("dry-run: no remote writes performed")
            return 0

        # Step 1: download the CURRENTLY INSTALLED package before any write.
        os.makedirs(history, exist_ok=True)
        previous = transport.get(target)
        if not previous:
            raise SetupError("cannot read the installed core %s; refusing to replace it" % target)
        previous_digest = sha256_bytes(previous)
        remote_sidecar = read_remote_text(transport, target + ".sha256").strip()
        remote_digest = remote_sidecar.split()[0].lower() if remote_sidecar else ""
        if remote_digest and len(remote_digest) == 64 and remote_digest != previous_digest:
            raise SetupError(
                "downloaded previous core sha256 %s does not match the on-device sidecar %s"
                % (previous_digest[:12], remote_digest[:12])
            )
        tmp_history = plan["history_path"] + ".tmp"
        with open(tmp_history, "wb") as fh:
            fh.write(previous)
        os.replace(tmp_history, plan["history_path"])
        if sha256_file(plan["history_path"]) != previous_digest:
            raise SetupError("local core-history backup failed its SHA-256 read-back check")
        _write_core_metadata(plan["history_path"], previous_digest)
        console.info("saved previous core: %s (%s)"
                     % (plan["history_path"], previous_digest[:12]))

        # Step 2: stage, apply, and poll health of the new package.
        # Any exception OR failed bounded health poll triggers automatic rollback.
        timeout = float(getattr(args, "status_timeout", 30.0))
        interval = float(getattr(args, "status_interval", 0.5))
        expected_version = (getattr(args, "expected_version", "") or "").strip() or None
        upgrade_error = None
        staged_local = None
        try:
            with open(args.new_xz, "rb") as fh:
                staged_bytes = fh.read()
            with tempfile.NamedTemporaryFile("wb", suffix=".xz", delete=False) as fh:
                fh.write(staged_bytes)
                staged_local = fh.name
            remote_stage = staged_core_path(args.core)
            transport.must("mkdir -p /var/run/zteplus/staging")
            transport.put(staged_local, remote_stage)
            for command in plan["commands"]:
                transport.must(command, timeout=180)
            status = wait_status_endpoint(
                transport,
                expected_driver=args.core,
                expected_version=expected_version,
                timeout=timeout,
                interval=interval,
            )
            console.info("status probe: %s" % ("OK" if status["ok"] else status.get("detail", "FAILED")))
            if status["ok"]:
                return 0
            upgrade_error = status.get("detail", "new core failed verification")
        except Exception as exc:
            upgrade_error = str(exc)
            console.warn("upgrade step failed (%s); triggering automatic rollback" % upgrade_error)
        finally:
            if staged_local and os.path.exists(staged_local):
                os.unlink(staged_local)

        # Step 3: automatic rollback to the verified previous package.
        console.warn("new core did not become ready (%s); rolling back to the saved package" % upgrade_error)
        rollback_local = None
        try:
            with tempfile.NamedTemporaryFile("wb", suffix=".xz", delete=False) as fh:
                fh.write(previous)
                rollback_local = fh.name
            transport.must("mkdir -p /var/run/zteplus/staging")
            transport.put(rollback_local, staged_core_path(args.core))
            for command in core_swap_commands(
                    args.core, new_xz_sha256=previous_digest, replace_in_place=True):
                transport.must(command, timeout=180)
            rolled = wait_status_endpoint(
                transport,
                expected_driver=args.core,
                timeout=timeout,
                interval=interval,
            )
        except Exception as rb_exc:
            raise SetupError(
                "new core failed (%s) and automatic rollback also failed: %s"
                % (upgrade_error, rb_exc)
            ) from rb_exc
        finally:
            if rollback_local and os.path.exists(rollback_local):
                os.unlink(rollback_local)
        console.info("rollback probe: %s" % ("OK" if rolled["ok"] else rolled.get("detail", "FAILED")))
        if rolled["ok"]:
            raise SetupError("new core failed verification (%s); previous core restored" % upgrade_error)
        raise SetupError("new core failed verification (%s) and rollback did not recover the service" % upgrade_error)
    finally:
        transport.close()


def cmd_rollback_core(args, console, transport=None) -> int:
    transport = transport or open_transport(args)
    try:
        history = os.path.join(args.backup_root, "core-history")
        candidates = sorted(
            [f for f in os.listdir(history) if f.startswith(args.core + "-") and f.endswith(".xz")],
            reverse=True,
        ) if os.path.isdir(history) else []
        if not candidates:
            raise SetupError("no previous %s core found in %s" % (args.core, history))
        chosen = candidates[0]
        path = os.path.join(history, chosen)
        digest = sha256_file(path)
        meta_path = path + ".sha256"
        if os.path.isfile(meta_path):
            with open(meta_path, encoding="ascii") as fh:
                recorded = fh.read().strip().split()[0].lower()
            if recorded != digest:
                raise SetupError("core-history metadata mismatch for %s" % chosen)
        console.info("rollback core: %s (%s)" % (chosen, digest[:12]))
        if args.dry_run:
            console.info("dry-run: no remote writes performed")
            return 0
        with open(path, "rb") as src_fh:
            previous_bytes = src_fh.read()
        with tempfile.NamedTemporaryFile("wb", suffix=".xz", delete=False) as fh:
            fh.write(previous_bytes)
            staged_local = fh.name
        try:
            remote_stage = staged_core_path(args.core)
            transport.must("mkdir -p /var/run/zteplus/staging")
            transport.put(staged_local, remote_stage)
            for command in core_swap_commands(args.core, new_xz_sha256=digest):
                transport.must(command, timeout=180)
        finally:
            os.unlink(staged_local)
        timeout = float(getattr(args, "status_timeout", 30.0))
        interval = float(getattr(args, "status_interval", 0.5))
        status = wait_status_endpoint(
            transport,
            expected_driver=args.core,
            timeout=timeout,
            interval=interval,
        )
        console.info("status probe: %s" % ("OK" if status["ok"] else status.get("detail", "FAILED")))
        return 0 if status["ok"] else 1
    finally:
        transport.close()


def find_latest_install_record(backup_root: str) -> str:
    """Return the newest `install-record.json` under backup_root, or ""."""
    if not os.path.isdir(backup_root):
        return ""
    found = []
    for base, _dirs, names in os.walk(backup_root):
        if RECORD_NAME in names:
            path = os.path.join(base, RECORD_NAME)
            found.append((os.path.getmtime(path), path))
    if not found:
        return ""
    return sorted(found)[-1][1]


def cmd_restore_stock(args, console, transport=None) -> int:
    record_path = args.record
    if not record_path:
        record_path = find_latest_install_record(args.backup_root)
        if record_path:
            console.info("using latest install record: %s" % record_path)
    if not record_path or not os.path.isfile(record_path):
        raise SetupError(
            "install record not found (pass --record <install-record.json>; "
            "it was written under backups/<timestamp>-stock/)"
        )
    record = load_install_record(record_path)
    if args.tier == "full" and not args.confirm_full_stock:
        raise SetupError("--tier full requires --confirm-full-stock (it removes rescue access)")
    plan = plan_restore(record, tier=args.tier, restore_config_bin=args.restore_config_bin)
    console.info("restore-stock plan (tier=%s):" % plan["tier"])
    for step in plan["steps"]:
        console.info("  [standard] %s" % step["step"])
    if plan["tier"] == "full":
        for step in plan["full_steps"]:
            suffix = ""
            if step.get("last"):
                suffix = " (LAST STEP)"
            elif step.get("manual"):
                suffix = " (MANUAL)"
            console.info("  [full]     %s%s" % (step["step"], suffix))
    else:
        console.info("  (full tier would additionally: %s)"
                     % "; ".join(s["step"] for s in plan["full_steps"]))
        if args.restore_config_bin:
            console.warn(
                "--restore-config-bin requires --tier full --confirm-full-stock "
                "(skipped in standard tier)"
            )
    console.info("  preserved: %s" % ", ".join(plan["preserve"]))
    if args.dry_run:
        console.info("dry-run: no remote writes performed")
        return 0
    transport = transport or open_transport(args)
    try:
        result = execute_restore(transport, record, plan, dry_run=False,
                                 verify_clean=verify_restore_clean)
    finally:
        transport.close()
    console.info("executed: %s" % ", ".join(result["executed"]))
    if result.get("pending_manual"):
        console.info("")
        console.info("manual action required (not executed automatically):")
        for item in result["pending_manual"]:
            console.info("  - %s" % item["step"])
            if item.get("config_bin"):
                console.info("    config.bin: %s" % item["config_bin"])
            if item.get("note"):
                console.info("    action: %s" % item["note"])
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="zteplus_setup.py",
        description="One-click installer / restorer for zteplus on BE5100 (4B8+).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_device_args(p, *, ssh=True):
        p.add_argument("--host", default="192.168.5.1")
        p.add_argument("--bind-addr", default="", help="wired NIC source address")
        if ssh:
            p.add_argument("--ssh-user",
                           default=os.environ.get("ROUTER_SSH_USER", "root"))
            p.add_argument("--ssh-key", default="")
            p.add_argument("--ssh-port", type=int, default=22)
        p.add_argument("--telnet-password", default="",
                       help="LAN Telnet password (bootstrap only)")
        p.add_argument("--telnet-port", type=int, default=TELNET_PORT)
        p.add_argument("--json", action="store_true")

    pre = sub.add_parser("preflight", help="read-only device gate check")
    add_device_args(pre)
    pre.add_argument("--core", default=DEFAULT_CORE, choices=sorted(CORES))
    pre.set_defaults(func=cmd_preflight)

    gen = sub.add_parser("gen-telnet-cfg", help="decode/patch/re-encode config.bin")
    gen.add_argument("--config-bin", required=True)
    gen.add_argument("--out", required=True)
    gen.add_argument("--telnet-password", default="",
                     help="explicit password (default: fresh random)")
    gen.add_argument("--disable", action="store_true", help="disable Telnet instead")
    gen.set_defaults(func=cmd_gen_telnet_cfg)

    boot = sub.add_parser("bootstrap-ssh", help="deploy independent SSH with a fresh key")
    add_device_args(boot)
    boot.add_argument("--key-out", required=True,
                      help="path for the new per-user Ed25519 private key")
    boot.add_argument("--lock-upgrade", action="store_true",
                      help="close the four silent-upgrade switches")
    boot.add_argument("--keep-telnet", action="store_true",
                      help="keep plaintext Telnet enabled (dev debugging only)")
    boot.add_argument("--record", default="", help="write a bootstrap record here")
    boot.add_argument("--allow-unverified", action="store_true")
    boot.add_argument("--dry-run", action="store_true")
    boot.set_defaults(func=cmd_bootstrap_ssh)

    inst = sub.add_parser("install", help="install zteplus end to end")
    add_device_args(inst)
    inst.add_argument("--core", default=DEFAULT_CORE, choices=sorted(CORES))
    inst.add_argument("--mode", default="hybrid",
                      choices=("bypass", "explicit", "hybrid", "tun_only"))
    inst.add_argument("--daemon", default=os.path.join(ROOT, "dist", "zteplus.xz"))
    inst.add_argument("--core-xz", default="", help="local <core>.xz")
    inst.add_argument("--panel", default="", help="zashboard dir or zashboard-*.zip")
    inst.add_argument("--ca-bundle", default="", help="public PEM roots for HTTPS subscriptions on firmware without system roots")
    china_rules = inst.add_mutually_exclusive_group()
    china_rules.add_argument("--china-ip-rules", default="", metavar="PATH",
                             help="use a local copy of the pinned China IP MRS rules")
    china_rules.add_argument("--skip-china-ip-rules", action="store_true",
                             help="offline install fallback: keep unmatched destinations direct")
    inst.add_argument("--trusted-cpk-key", action="append", default=[],
                      help="base64 Ed25519 public key (raw 32-byte value, not a file path) "
                           "trusted for .cpk signature verification")
    inst.add_argument("--backup-root", default=os.path.join(ROOT, "backups"))
    inst.add_argument("--web-password", default=os.environ.get("ROUTER_PW", ""))
    inst.add_argument("--firmware", default=FIRMWARE_BASELINE)
    inst.add_argument("--include-ssh", action="store_true",
                      help="budget for a co-deployed ssh32 tree")
    inst.add_argument("--bootstrap-record", default="",
                      help="bootstrap-ssh install-record.json to preserve SSH/Telnet/switches")
    inst.add_argument("--allow-unsigned-plugins", action="store_true",
                      help="development only: set auth.require_signature=false")
    inst.add_argument("--skip-backup", action="store_true")
    inst.add_argument("--dry-run", action="store_true")
    inst.set_defaults(func=cmd_install)

    up = sub.add_parser("upgrade-core", help="swap the proxy core safely")
    add_device_args(up)
    up.add_argument("--core", default=DEFAULT_CORE, choices=sorted(CORES))
    up.add_argument("--new-xz", required=True)
    up.add_argument("--expected-version", default="",
                    help="optional expected core version string verified after restart")
    up.add_argument("--status-timeout", type=float, default=30.0,
                    help="seconds to poll /api/v1/ha/state after core swap (default: 30)")
    up.add_argument("--status-interval", type=float, default=0.5,
                    help="seconds between status probes (default: 0.5)")
    up.add_argument("--backup-root", default=os.path.join(ROOT, "backups"))
    up.add_argument("--dry-run", action="store_true")
    up.set_defaults(func=cmd_upgrade_core)

    rb = sub.add_parser("rollback-core", help="restore a previous core from history")
    add_device_args(rb)
    rb.add_argument("--core", default=DEFAULT_CORE, choices=sorted(CORES))
    rb.add_argument("--status-timeout", type=float, default=30.0,
                    help="seconds to poll /api/v1/ha/state after rollback (default: 30)")
    rb.add_argument("--status-interval", type=float, default=0.5,
                    help="seconds between status probes (default: 0.5)")
    rb.add_argument("--backup-root", default=os.path.join(ROOT, "backups"))
    rb.add_argument("--dry-run", action="store_true")
    rb.set_defaults(func=cmd_rollback_core)

    rest = sub.add_parser("restore-stock", help="two-tier rollback to stock")
    add_device_args(rest)
    rest.add_argument("--record", default="",
                      help="install-record.json path (default: newest under --backup-root)")
    rest.add_argument("--backup-root", default=os.path.join(ROOT, "backups"))
    rest.add_argument("--tier", default="standard", choices=("standard", "full"))
    rest.add_argument("--confirm-full-stock", action="store_true")
    rest.add_argument("--restore-config-bin", action="store_true")
    rest.add_argument("--dry-run", action="store_true")
    rest.set_defaults(func=cmd_restore_stock)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    console = Console()
    try:
        return args.func(args, console)
    except SetupError as exc:
        console.error(str(exc))
        return 2
    except KeyboardInterrupt:
        console.error("interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
