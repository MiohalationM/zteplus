"""Read-only device health and security check for BE5100 (ZXSLC SR7100).

Safety contract (strictly read-only):
  * live mode uses SSH public-key auth and only read-only commands;
  * no `sendcmd 1 DB set/save`, no reboot, no iptables/ip rule/ip route change,
    no MTD write, no /Plugin, /usercfg, /defcfg or /wlan write;
  * never reads or prints web/telnet passwords, Wi-Fi PSK, CloudServer.TLSPW,
    SSH host private keys, authorized_keys, /etc/shadow, /etc/*.key, device SN
    or MAC addresses, or local absolute paths;
  * CloudServer/TelnetCfg are filtered on the device before transmission, so
    only an explicit non-secret allowlist crosses the SSH channel.

Usage:
  python tools/health_check.py --live
  python tools/health_check.py --live --json
  python tools/health_check.py --offline-config backups/v0.1-baseline/config.bin

Exit codes:
  0  no FAIL (PASS/WARN/INFO)
  1  at least one FAIL (or any WARN with --strict)
  2  command-line usage error (argparse)
"""
import argparse
import json
import os
import re
import subprocess
import sys
import textwrap
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if HERE not in sys.path:
    sys.path.insert(0, HERE)

TOOL = "health_check"
VERSION = "1.0.0"

STATUSES = ("PASS", "WARN", "FAIL", "INFO")
SECTION_RE = re.compile(r"^===HC:([a-z0-9_]+)===$")
TBL_RE = re.compile(r'<Tbl\s+name="([^"]+)"')
ROW_RE = re.compile(r'<Row\s+No="(\d+)"')
DM_RE = re.compile(r'<DM\b[^>]*>')
NAME_RE = re.compile(r'\sname="([^"]+)"')
VAL_RE = re.compile(r'\sval="([^"]*)"')
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
WIN_PATH_RE = re.compile(r"(?i)\b[a-z]:\\[^\s]+")
NIX_PATH_RE = re.compile(r"(?i)(?:/home|/users|/tmp|/private|/var/folders)/[^\s]+")
DROPBEAR_EXE_RE = re.compile(r"(?:^|/)dropbear(?:\s|$)", re.IGNORECASE)

# Only these table/field names are ever retained from config XML or sendcmd.
OFFLINE_WHITELIST = {
    "CloudServer": {"AutoUpgrade", "ScheduledUpgrade", "StartTime", "EndTime"},
    "TimeUpgrade": {"StartTime", "EndTime", "TimerSwitch"},
    "Upgrade": {"UpgradeUserCfgEn"},
    "TelnetCfg": {"TS_Enable", "Lan_Enable", "TS_Port"},
    "QDCfg": {
        "QdUUplugindEnable",
        "OwdptsplugindEnable",
        "YbbPlugindEnable",
        "OwjdxbPlugindEnable",
    },
    "DEV.PluginInfo": {"Name", "Version", "Enable", "Status"},
    "PluginInfo": {"Name", "Version", "Enable", "Status"},
    "LXCInfo": {"LXCName", "Enable", "Status", "ConfFile"},
    "DLSPEEDPLUGIN": {"Enable", "Status"},
}

LIVE_CFG_MAP = {
    "cfg_cloudserver": {
        "CloudServer": {"AutoUpgrade", "ScheduledUpgrade", "StartTime", "EndTime"}
    },
    "cfg_timeupgrade": {"TimeUpgrade": {"StartTime", "EndTime", "TimerSwitch"}},
    "cfg_upgrade": {"Upgrade": {"UpgradeUserCfgEn"}},
    "cfg_qdcfg": {
        "QDCfg": {
            "QdUUplugindEnable",
            "OwdptsplugindEnable",
            "YbbPlugindEnable",
            "OwjdxbPlugindEnable",
        }
    },
    "cfg_telnetcfg": {"TelnetCfg": {"TS_Enable", "Lan_Enable", "TS_Port"}},
    "cfg_devplugininfo": {"DEV.PluginInfo": {"Name", "Version", "Enable", "Status"}},
    "cfg_plugininfo": {"PluginInfo": {"Name", "Version", "Enable", "Status"}},
    "cfg_lxcinfo": {"LXCInfo": {"LXCName", "Enable", "Status", "ConfFile"}},
    "cfg_dlspeedplugin": {"DLSPEEDPLUGIN": {"Enable", "Status"}},
}

# The live probe is intentionally a single `sh -s` script so that no shell
# quoting is needed and every command is visibly read-only.  `grep` filters the
# sensitive CloudServer/TelnetCfg rows before they leave the device.
LIVE_SCRIPT = r"""echo "===HC:meta==="
id -u 2>/dev/null
echo "===HC:verinfo==="
cat /proc/zte/verinfo/softVersion 2>/dev/null
echo "---othersoft"
cat /proc/zte/verinfo/othersoftVersion 2>/dev/null
echo "---versionstates"
cat /proc/zte/verinfo/versionstates 2>/dev/null
echo "===HC:generation==="
test -x /kmodule/bin/owdplugind && echo "owdplugind=1" || echo "owdplugind=0"
if [ -x /lxc/lxclower/bin/pluginmgr ]
then
  echo "pluginmgr=1"
  echo "pluginmgr_path=/lxc/lxclower/bin/pluginmgr"
elif [ -x /kmodule/bin/pluginmgr ]
then
  echo "pluginmgr=1"
  echo "pluginmgr_path=/kmodule/bin/pluginmgr"
else
  echo "pluginmgr=0"
  echo "pluginmgr_path=missing"
fi
(test -x /kmodule/bin/dlspeedplugind || test -x /bin/dlspeedplugind) && echo "dlspeedplugind=1" || echo "dlspeedplugind=0"
(test -x /kmodule/bin/lxcmgr || test -x /bin/lxcmgr) && echo "lxcmgr=1" || echo "lxcmgr=0"
test -d /lxc && echo "lxc_dir=1" || echo "lxc_dir=0"
echo "===HC:lxc==="
lxc-ls 2>/dev/null
echo "---lxc-info"
lxc-info -n nativeC 2>/dev/null | grep -iE '^[[:space:]]*(Name|State|PID):'
echo "---rootfs"
grep -E 'lxc.rootfs.path' /lxc/nativeC.conf 2>/dev/null
echo "===HC:cfg_cloudserver==="
sendcmd 1 DB p CloudServer 2>/dev/null | grep -E '<Tbl|<Row|name="(AutoUpgrade|ScheduledUpgrade|StartTime|EndTime)"'
echo "===HC:cfg_timeupgrade==="
sendcmd 1 DB p TimeUpgrade 2>/dev/null | grep -E '<Tbl|<Row|name="(StartTime|EndTime|TimerSwitch)"'
echo "===HC:cfg_upgrade==="
sendcmd 1 DB p Upgrade 2>/dev/null | grep -E '<Tbl|<Row|name="(UpgradeUserCfgEn)"'
echo "===HC:cfg_qdcfg==="
sendcmd 1 DB p QDCfg 2>/dev/null | grep -E '<Tbl|<Row|name="(QdUUplugindEnable|OwdptsplugindEnable|YbbPlugindEnable|OwjdxbPlugindEnable)"'
echo "===HC:cfg_telnetcfg==="
sendcmd 1 DB p TelnetCfg 2>/dev/null | grep -E '<Tbl|<Row|name="(TS_Enable|Lan_Enable|TS_Port)"'
echo "===HC:cfg_devplugininfo==="
sendcmd 1 DB p DEV.PluginInfo 2>/dev/null | grep -E '<Tbl|<Row|name="(Name|Version|Enable|Status)"'
echo "===HC:cfg_plugininfo==="
sendcmd 1 DB p PluginInfo 2>/dev/null | grep -E '<Tbl|<Row|name="(Name|Version|Enable|Status)"'
echo "===HC:cfg_lxcinfo==="
sendcmd 1 DB p LXCInfo 2>/dev/null | grep -E '<Tbl|<Row|name="(LXCName|Enable|Status|ConfFile)"'
echo "===HC:cfg_dlspeedplugin==="
sendcmd 1 DB p DLSPEEDPLUGIN 2>/dev/null | grep -E '<Tbl|<Row|name="(Enable|Status)"'
echo "===HC:nand==="
for f in /sys/class/mtd/mtd*/bad_blocks
do
  [ -e "$f" ] || continue
  echo "$f=$(cat "$f" 2>/dev/null)"
done
echo "===HC:nand_names==="
for f in /sys/class/mtd/mtd*/name
do
  [ -e "$f" ] || continue
  echo "$f=$(cat "$f" 2>/dev/null)"
done
echo "===HC:dmesg==="
dmesg 2>/dev/null | grep -i jffs2
echo "__dmesg_checked__"
echo "===HC:df_before==="
df -k /Plugin 2>/dev/null
echo "===HC:persistence==="
echo "etc_version=$(cat /etc/owdpts/bin/.version 2>/dev/null)"
echo "plugin_version=$(cat /Plugin/owdpts/bin/.version 2>/dev/null)"
if [ -f /Plugin/owdpts/start.sh ]
then
  echo "hook_count=$(grep -c ssh32 /Plugin/owdpts/start.sh 2>/dev/null)"
else
  echo "hook_count=missing"
fi
test -f /Plugin/ssh32/start.sh && echo "ssh32_start=present" || echo "ssh32_start=missing"
echo "ssh32_backups_begin"
ls -1 /Plugin/ssh32/start.sh.orig* 2>/dev/null
echo "ssh32_backups_end"
echo "uu_paths_begin"
ls -d /Plugin/uu* 2>/dev/null
echo "uu_paths_end"
echo "===HC:security==="
netstat -lnt 2>/dev/null
echo "===HC:srvdrop==="
iptables -t filter -S srvdrop 2>/dev/null
echo "===HC:srvcntrl==="
iptables -t filter -S srvcntrl 2>/dev/null
echo "===HC:fwinput==="
iptables -t filter -S fwinput 2>/dev/null
echo "===HC:sec_zteplus==="
iptables -t filter -S ZTEPLUS_SEC_GUARD 2>/dev/null
iptables -t filter -S INPUT 2>/dev/null | grep -E 'ZTEPLUS_SEC_GUARD|9099' 2>/dev/null
ip6tables -S ZTEPLUS_IPV6_ALLOW 2>/dev/null
echo "===HC:ps==="
ps 2>/dev/null
echo "===HC:dropbear_pids==="
pgrep -f dropbear 2>/dev/null
echo "===HC:runtime==="
cat /proc/meminfo 2>/dev/null
echo "===HC:conntrack==="
cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null
cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null
echo "===HC:ffe==="
cat /proc/zte/sys/ffe/ffeinfo 2>/dev/null
echo "===HC:softirqs==="
cat /proc/softirqs 2>/dev/null
echo "===HC:iprule==="
ip rule show 2>/dev/null
echo "===HC:df_after==="
df -k /Plugin 2>/dev/null
echo "===HC:end==="
exit 0
"""

EXPECTED_SECTIONS = {
    "meta",
    "verinfo",
    "generation",
    "lxc",
    "cfg_cloudserver",
    "cfg_timeupgrade",
    "cfg_upgrade",
    "cfg_qdcfg",
    "cfg_telnetcfg",
    "cfg_devplugininfo",
    "cfg_plugininfo",
    "cfg_lxcinfo",
    "cfg_dlspeedplugin",
    "nand",
    "nand_names",
    "dmesg",
    "df_before",
    "persistence",
    "security",
    "srvdrop",
    "srvcntrl",
    "fwinput",
    "sec_zteplus",
    "ps",
    "dropbear_pids",
    "runtime",
    "conntrack",
    "ffe",
    "softirqs",
    "iprule",
    "df_after",
    "end",
}


class LiveError(Exception):
    """Live probe could not be completed safely."""


class OfflineError(Exception):
    """Offline config could not be decoded/audited."""


def utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_text(value):
    """Collapse raw text and remove path/MAC-shaped tokens (defense in depth)."""
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    text = WIN_PATH_RE.sub("<path>", text)
    text = NIX_PATH_RE.sub("<path>", text)
    text = MAC_RE.sub("<mac>", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:600]


def make_check(cid, category, status, summary, detail="", recommendation=""):
    if status not in STATUSES:
        status = "INFO"
    return {
        "id": cid,
        "category": category,
        "status": status,
        "summary": sanitize_text(summary),
        "detail": sanitize_text(detail),
        "recommendation": sanitize_text(recommendation),
    }


def combine_status(statuses):
    """FAIL > WARN > PASS > INFO (INFO is neutral for aggregate checks)."""
    values = list(statuses)
    if "FAIL" in values:
        return "FAIL"
    if "WARN" in values:
        return "WARN"
    if "PASS" in values:
        return "PASS"
    return "INFO"


def summarize(checks):
    counts = {name: 0 for name in STATUSES}
    for check in checks:
        counts[check["status"]] += 1
    if counts["FAIL"]:
        overall = "FAIL"
    elif counts["WARN"]:
        overall = "WARN"
    elif counts["PASS"]:
        overall = "PASS"
    else:
        overall = "INFO"
    counts["overall"] = overall
    return counts


def compute_exit_code(checks, strict=False):
    if any(check["status"] == "FAIL" for check in checks):
        return 1
    if strict and any(check["status"] == "WARN" for check in checks):
        return 1
    return 0


def parse_sections(text):
    sections = {}
    current = None
    buffer = []
    normalized = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    for line in normalized.split("\n"):
        match = SECTION_RE.match(line.strip())
        if match:
            if current is not None:
                sections[current] = "\n".join(buffer).strip("\n")
            current = match.group(1)
            buffer = []
        elif current is not None:
            buffer.append(line)
    if current is not None:
        sections[current] = "\n".join(buffer).strip("\n")
    return sections


def parse_kv(text):
    result = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower().replace(" ", "_")
        if key:
            result[key] = value.strip()
    return result


def parse_assignments(text):
    """Parse simple key=value probe sections (generation, persistence)."""
    result = {}
    for line in (text or "").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower().replace(" ", "_")
        if key:
            result[key] = value.strip()
    return result


def parse_verinfo(text):
    """Split softVersion / othersoftVersion / versionstates (read-only)."""
    soft_version = ""
    backup_version = ""
    state_lines = []
    mode = "soft"
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line == "---othersoft":
            mode = "othersoft"
            continue
        if line == "---versionstates":
            mode = "states"
            continue
        if not line:
            continue
        if mode == "soft":
            if not soft_version:
                soft_version = line
        elif mode == "othersoft":
            if not backup_version:
                backup_version = line
        else:
            state_lines.append(raw)
    return soft_version, backup_version, "\n".join(state_lines)


def parse_int(value):
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        return int(text, 10)
    except (TypeError, ValueError):
        return None


def flag_value(flags, name):
    return parse_int(flags.get(name))


def version_tuple(value):
    numbers = re.findall(r"\d+", value or "")
    if not numbers:
        return None
    return tuple(int(number) for number in numbers)


def parse_tables(text, whitelist_map):
    """Parse DB XML, retaining only explicit allowlisted fields.

    Values for any field not present in `whitelist_map` are never captured.
    This is the core secret-leak guard for both live `sendcmd` output and
    offline `config.xml` / decoded `config.bin`.
    """
    tables = {}
    current = None
    row = None
    for raw in (text or "").splitlines():
        line = raw.strip()
        table_match = TBL_RE.search(line)
        if table_match:
            name = table_match.group(1)
            if name in whitelist_map:
                tables.setdefault(name, [])
                current = name
                row = None
            else:
                current = None
                row = None
            continue
        if current is None:
            continue
        if ROW_RE.search(line):
            row = {}
            tables[current].append(row)
            continue
        for dm in DM_RE.findall(line):
            name_match = NAME_RE.search(dm)
            if not name_match or name_match.group(1) not in whitelist_map[current]:
                continue
            value_match = VAL_RE.search(dm)
            if not value_match:
                continue
            if row is None:
                row = {}
                tables[current].append(row)
            row[name_match.group(1)] = value_match.group(1)
    return tables


def first_row(tables, table):
    rows = tables.get(table) or []
    return rows[0] if rows else {}


def field_int(row, field):
    return parse_int(row.get(field))


def row_count(tables, table):
    return len(tables.get(table) or [])


def parse_df(text, mount="/Plugin"):
    prev_fs = ""
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) == 1:
            prev_fs = parts[0]
            continue
        if len(parts) >= 5 and parts[-1] == mount:
            if len(parts) >= 6:
                fs = parts[0]
                total = parse_int(parts[-5])
                used = parse_int(parts[-4])
                available = parse_int(parts[-3])
            else:
                fs = prev_fs or "unknown"
                total = parse_int(parts[0])
                used = parse_int(parts[1])
                available = parse_int(parts[2])
            if total is not None and used is not None and available is not None:
                return {
                    "filesystem": fs,
                    "total_kib": total,
                    "used_kib": used,
                    "available_kib": available,
                    "mount": mount,
                }
        prev_fs = ""
    return None


def parse_netstat(text):
    listeners = []
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) < 6:
            continue
        if parts[0] not in ("tcp", "tcp6"):
            continue
        if parts[-1] != "LISTEN":
            continue
        local = parts[3]
        if ":" not in local:
            continue
        address, port_text = local.rsplit(":", 1)
        port = parse_int(port_text)
        if port is None:
            continue
        listeners.append({"proto": parts[0], "address": address, "port": port})
    return listeners


def address_class(address):
    value = (address or "").strip("[]")
    if value in ("0.0.0.0", "::", "*"):
        return "wildcard"
    if re.match(r"^::%\d+$", value):
        return "wildcard"
    if value.startswith("127.") or value == "::1":
        return "loopback"
    return "specific"


def parse_iptables(text):
    rules = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line.startswith("-A "):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        chain = parts[1]
        target = ""
        if "-j" in parts:
            index = parts.index("-j")
            if index + 1 < len(parts):
                target = parts[index + 1].upper()
        dports = set()
        for index, token in enumerate(parts):
            if token not in ("--dport", "--dports"):
                continue
            if index + 1 >= len(parts):
                continue
            for item in parts[index + 1].split(","):
                if ":" in item:
                    start_text, end_text = item.split(":", 1)
                    start = parse_int(start_text)
                    end = parse_int(end_text)
                    if start is not None and end is not None:
                        dports.update(range(start, end + 1))
                else:
                    port = parse_int(item)
                    if port is not None:
                        dports.add(port)
        rules.append(
            {
                "chain": chain,
                "target": target,
                "dports": dports,
                "devwl": "devwl" in parts,
            }
        )
    return rules


def iptables_drops_port(rules, port):
    for rule in rules:
        if rule["target"] in ("DROP", "REJECT") and port in rule["dports"]:
            return True
    return False


def parse_ps(text):
    entries = []
    for line in (text or "").splitlines():
        parts = line.split(None, 6)
        if len(parts) < 6 or not parts[0].isdigit():
            continue
        pid = int(parts[0])
        if len(parts) >= 7 and re.match(r"^<\d+>$", parts[5]):
            command = parts[6]
        else:
            command = " ".join(parts[5:])
        entries.append({"pid": pid, "command": command.strip()})
    return entries


def command_basename(command):
    tokens = (command or "").split()
    if not tokens:
        return ""
    return tokens[0].rsplit("/", 1)[-1].lower()


def find_dropbear_pids(entries, pgrep_text=""):
    """Collect only dropbear PIDs, using pgrep -f as the primary probe.

    On this platform dropbear may be launched through /lib/ld-linux.so.3, so a
    ps entry can show only the loader name.  `pgrep -f dropbear` resolves that
    without reading every /proc/<pid>/cmdline.  The loader fallback is used only
    when neither pgrep nor a direct dropbear process name is available.
    """
    pids = []
    seen = set()

    def add(pid):
        if isinstance(pid, int) and pid > 0 and pid not in seen:
            seen.add(pid)
            pids.append(pid)

    for line in (pgrep_text or "").splitlines():
        add(parse_int(line.strip()))

    direct = []
    loader = []
    for entry in entries:
        base = command_basename(entry["command"])
        if "dropbear" in base:
            direct.append(entry["pid"])
        elif base == "ld-linux.so.3":
            loader.append(entry["pid"])
    for pid in direct:
        add(pid)
    if not pids:
        for pid in loader:
            add(pid)
    return pids


def process_running(entries, name):
    """True when a ps entry's command basename equals name (e.g. pluginmgr)."""
    wanted = (name or "").lower()
    return any(command_basename(entry["command"]) == wanted for entry in entries)


def lxc_start_running(entries):
    """True when an lxc-start process is present (ps may omit its arguments)."""
    return any(
        command_basename(entry["command"]) == "lxc-start" for entry in entries
    )


def parse_meminfo(text):
    result = {}
    for line in (text or "").splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        match = re.match(r"\s*(\d+)", value)
        if match:
            result[key.strip().lower()] = int(match.group(1))
    return result


def parse_softirqs(text):
    cpu_names = []
    for line in (text or "").splitlines():
        if "CPU0" in line and "CPU1" in line:
            cpu_names = re.findall(r"CPU\d+", line)
        if line.strip().startswith("NET_RX:"):
            numbers = re.findall(r"\d+", line.split(":", 1)[1])
            if not cpu_names:
                cpu_names = ["CPU%d" % index for index in range(len(numbers))]
            return {
                cpu_names[index]: int(numbers[index])
                for index in range(min(len(cpu_names), len(numbers)))
            }
    return {}


def parse_ffe(text):
    result = {}
    patterns = {
        "overflow_cnt": r"overflow_cnt\s*:\s*(\d+)",
        "curr": r"\bcurr\s*:\s*(\d+)",
        "max_flow": r"max\s+flow\s*:\s*(\d+)",
        "high_wm": r"high_wm\s*:\s*(\d+)",
    }
    for key, pattern in patterns.items():
        match = re.search(pattern, text or "")
        if match:
            result[key] = int(match.group(1))
    return result


def parse_bad_blocks(text):
    result = {}
    for line in (text or "").splitlines():
        match = re.search(r"mtd(\d+)/bad_blocks\s*=\s*(\d+)", line)
        if not match:
            match = re.match(r"^mtd(\d+)\s*=\s*(\d+)$", line.strip())
        if match:
            result[int(match.group(1))] = int(match.group(2))
    return result


def parse_mtd_names(text):
    result = {}
    for line in (text or "").splitlines():
        match = re.search(r"mtd(\d+)/name\s*=\s*(.+)$", line)
        if not match:
            match = re.match(r"^mtd(\d+)\s*=\s*(.+)$", line.strip())
        if match:
            result[int(match.group(1))] = match.group(2).strip()
    return result


def count_jffs2_crc(text):
    counts = {"data": 0, "node": 0, "other": 0}
    offsets = []
    for line in (text or "").splitlines():
        lowered = line.lower()
        if "jffs2" not in lowered or "crc" not in lowered:
            continue
        if "data crc" in lowered:
            counts["data"] += 1
        elif "node crc" in lowered:
            counts["node"] += 1
        else:
            counts["other"] += 1
        # Only "at 0x..." is the flash offset; "read 0x..." and
        # "calculated 0x..." are CRC values, never flash addresses.
        for offset in re.findall(r"\bat\s+(0x[0-9a-f]+)", lowered):
            if offset not in offsets and len(offsets) < 5:
                offsets.append(offset)
    return counts, offsets


def parse_ip_rule(text):
    rules = []
    for line in (text or "").splitlines():
        match = re.match(r"^\s*(\d+):\s*(.*)$", line)
        if not match:
            continue
        pref = int(match.group(1))
        rest = match.group(2)
        mark = None
        mark_match = re.search(
            r"fwmark\s+(0x[0-9a-fA-F]+)(?:/0x[0-9a-fA-F]+)?", rest
        )
        if mark_match:
            mark = int(mark_match.group(1), 16)
        table = None
        table_match = re.search(r"(?:lookup|table)\s+(\S+)", rest)
        if table_match:
            table = table_match.group(1)
        rules.append({"pref": pref, "mark": mark, "table": table})
    return rules


def reserved_conflicts(rules):
    conflicts = []
    for rule in rules:
        if rule["pref"] == 100 and "pref 100" not in conflicts:
            conflicts.append("pref 100")
        if rule["table"] == "1000" and "table 1000" not in conflicts:
            conflicts.append("table 1000")
        if rule["mark"] == 0x100000 and "fwmark 0x100000" not in conflicts:
            conflicts.append("fwmark 0x100000")
    return conflicts


def detect_generation(soft_version, flags):
    owd = flag_value(flags, "owdplugind")
    pluginmgr = flag_value(flags, "pluginmgr")
    if pluginmgr == 1 and owd != 1:
        return "4B8-lxc-pluginmgr"
    if owd == 1:
        return "3B7-legacy-plugind"
    version = (soft_version or "").upper()
    if "4B8" in version:
        return "4B8-lxc-pluginmgr"
    if "3B7" in version:
        return "3B7-legacy-plugind"
    return "unknown"


def parse_lxc(text):
    """Parse the read-only LXC probe (names, Name/State/PID, rootfs path)."""
    result = {"names": [], "info": {}, "rootfs": ""}
    mode = "names"
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line == "---lxc-info":
            mode = "info"
            continue
        if line == "---rootfs":
            mode = "rootfs"
            continue
        if not line:
            continue
        if mode == "names":
            result["names"].append(line)
        elif mode == "info" and ":" in line:
            key, value = line.split(":", 1)
            result["info"][key.strip().lower()] = value.strip()
        elif mode == "rootfs" and "lxc.rootfs.path" in line:
            result["rootfs"] = line
    return result


def lxc_native_running(lxc, entries):
    state = (lxc["info"].get("state") or "").upper()
    if state:
        return state == "RUNNING"
    return "nativeC" in lxc["names"] and lxc_start_running(entries)


def lxc_rootfs_overlay(lxc):
    rootfs = (lxc["rootfs"] or "").lower()
    return "overlayfs" in rootfs and ("/apps/apps" in rootfs or "/plugin" in rootfs)


def live_config_tables(sections):
    tables = {}
    for section, whitelist in LIVE_CFG_MAP.items():
        tables.update(parse_tables(sections.get(section, ""), whitelist))
    return tables


def eval_firmware_ab_slots(sections):
    soft_version, backup_version, states_part = parse_verinfo(
        sections.get("verinfo", "")
    )
    states = parse_kv(states_part)
    flags = parse_assignments(sections.get("generation", ""))
    generation = detect_generation(soft_version, flags)
    cur_bad = parse_int(states.get("curverisbad"))
    back_bad = parse_int(states.get("backverisbad"))
    cur_serial = parse_int(states.get("curverserialnumber"))
    back_serial = parse_int(states.get("backverserialnumber"))
    max_version = parse_int(states.get("maxversionum"))
    pluginmgr_path = flags.get("pluginmgr_path", "unknown")
    ps_entries = parse_ps(sections.get("ps", ""))
    pluginmgr_run = process_running(ps_entries, "pluginmgr")
    lxcmgr_run = process_running(ps_entries, "lxcmgr")
    backup_note = ""
    if backup_version and backup_version != soft_version:
        backup_note = ", backup %s" % backup_version

    if cur_bad is None or back_bad is None:
        status = "WARN"
        summary = "%s (%s%s); A/B state incomplete" % (
            soft_version or "unknown firmware",
            generation,
            backup_note,
        )
    elif cur_bad != 0 or back_bad != 0:
        status = "FAIL"
        summary = "%s (%s%s); bad A/B slot detected" % (
            soft_version or "unknown firmware",
            generation,
            backup_note,
        )
    else:
        status = "PASS"
        summary = "%s (%s%s); A/B slots healthy" % (
            soft_version or "unknown firmware",
            generation,
            backup_note,
        )

    detail = (
        "curverIsBad=%s backverIsBad=%s; fw slot serial current=%s back=%s "
        "maxversionum=%s; othersoftVersion=%s; probe owdplugind=%s pluginmgr=%s "
        "pluginmgr_run=%d pluginmgr_path=%s dlspeedplugind=%s lxcmgr=%s "
        "lxcmgr_run=%d lxc_dir=%s"
        % (
            cur_bad,
            back_bad,
            cur_serial,
            back_serial,
            max_version,
            backup_version or "unknown",
            flag_value(flags, "owdplugind"),
            flag_value(flags, "pluginmgr"),
            1 if pluginmgr_run else 0,
            pluginmgr_path,
            flag_value(flags, "dlspeedplugind"),
            flag_value(flags, "lxcmgr"),
            1 if lxcmgr_run else 0,
            flag_value(flags, "lxc_dir"),
        )
    )
    recommendation = (
        "No action when both slots are healthy. Do not flash, switch slots or "
        "write MTD while curverIsBad/backverIsBad is non-zero."
    )
    if backup_version and backup_version != soft_version:
        recommendation += (
            " A rollback would return to the backup slot (%s), which may use a "
            "different plugin/LXC generation." % backup_version
        )
    return make_check(
        "firmware_ab_slots", "firmware", status, summary, detail, recommendation
    )


def eval_autoupgrade(tables):
    cloud = first_row(tables, "CloudServer")
    timeup = first_row(tables, "TimeUpgrade")
    upgrade = first_row(tables, "Upgrade")
    auto = field_int(cloud, "AutoUpgrade")
    scheduled = field_int(cloud, "ScheduledUpgrade")
    timer = field_int(timeup, "TimerSwitch")
    user_cfg = field_int(upgrade, "UpgradeUserCfgEn")
    start = cloud.get("StartTime") or timeup.get("StartTime")
    end = cloud.get("EndTime") or timeup.get("EndTime")
    missing = [
        name
        for name, value in (
            ("AutoUpgrade", auto),
            ("ScheduledUpgrade", scheduled),
            ("TimerSwitch", timer),
            ("UpgradeUserCfgEn", user_cfg),
        )
        if value is None
    ]

    if (auto is not None and auto != 0) or (user_cfg is not None and user_cfg != 0):
        status = "FAIL"
        summary = "silent upgrade risk: AutoUpgrade=%s UpgradeUserCfgEn=%s" % (
            auto,
            user_cfg,
        )
        recommendation = (
            "Disable all four silent-upgrade switches with an approved change: "
            "CloudServer.0.AutoUpgrade=0, CloudServer.0.ScheduledUpgrade=0, "
            "TimeUpgrade.0.TimerSwitch=0, Upgrade.0.UpgradeUserCfgEn=0. "
            "This tool is read-only."
        )
    elif missing:
        status = "WARN"
        summary = "cannot confirm all four silent-upgrade switches"
        recommendation = (
            "Re-run with uid 0 and verify sendcmd DB p CloudServer/TimeUpgrade/"
            "Upgrade. Missing: %s." % ", ".join(missing)
        )
    elif auto == 0 and (scheduled == 1 or timer == 1):
        status = "WARN"
        summary = (
            "AutoUpgrade=0 but upgrade window armed "
            "(ScheduledUpgrade=%s TimerSwitch=%s)" % (scheduled, timer)
        )
        recommendation = (
            "AutoUpgrade is already 0, but ScheduledUpgrade/TimerSwitch keep the "
            "02:00-05:00 window armed. Set all four fields to 0 for a complete disable."
        )
    elif auto == 0 and scheduled == 0 and timer == 0 and user_cfg == 0:
        status = "PASS"
        summary = "all four silent-upgrade switches are 0"
        recommendation = (
            "No action; silent upgrade is fully disabled. Keep these four fields "
            "at 0 after any config restore."
        )
    else:
        status = "WARN"
        summary = "unexpected silent-upgrade switch combination"
        recommendation = (
            "Review CloudServer/TimeUpgrade/Upgrade switches; all four must be 0."
        )

    detail = (
        "AutoUpgrade=%s ScheduledUpgrade=%s TimerSwitch=%s UpgradeUserCfgEn=%s; "
        "window=%s-%s; missing=%s"
        % (
            auto,
            scheduled,
            timer,
            user_cfg,
            start or "unknown",
            end or "unknown",
            ",".join(missing) if missing else "none",
        )
    )
    return make_check(
        "autoupgrade_switches", "upgrade", status, summary, detail, recommendation
    )


def _bad_blocks_detail(bad, names):
    non_zero = []
    for mtd, count in sorted(bad.items()):
        if count > 0:
            label = names.get(mtd, "mtd%d" % mtd)
            non_zero.append("mtd%d(%s)=%d" % (mtd, label, count))
    if non_zero:
        return "bad_blocks: " + " ".join(non_zero)
    if bad:
        return "bad_blocks: all %d MTD devices report 0" % len(bad)
    return "bad_blocks: sysfs attribute not exposed"


def eval_nand_flash(sections):
    bad = parse_bad_blocks(sections.get("nand", ""))
    names = parse_mtd_names(sections.get("nand_names", ""))
    crc_counts, crc_offsets = count_jffs2_crc(sections.get("dmesg", ""))
    df = parse_df(sections.get("df_before", ""))

    if not bad:
        bad_status = "WARN"
        bad_summary = "bad_blocks unavailable"
    elif any(count > 0 for count in bad.values()):
        bad_status = "FAIL"
        bad_summary = "bad NAND block detected"
    else:
        bad_status = "PASS"
        bad_summary = "no bad NAND blocks"

    total_crc = sum(crc_counts.values())
    read_time_only = (
        crc_counts["data"] > 0
        and crc_counts["node"] == 0
        and crc_counts["other"] == 0
    )
    if not sections.get("dmesg", "").strip():
        crc_status = "INFO"
        crc_summary = "dmesg empty or unavailable"
    elif total_crc > 0:
        crc_status = "WARN"
        if read_time_only:
            crc_summary = "JFFS2 read-time Data CRC notices: %d" % total_crc
        else:
            crc_summary = "JFFS2 CRC errors: %d" % total_crc
    else:
        crc_status = "INFO"
        crc_summary = "no JFFS2 CRC errors in current dmesg"

    if df is None:
        df_status = "WARN"
        df_summary = "/Plugin df unavailable"
        free_text = "unknown"
    else:
        free_kib = df["available_kib"]
        free_text = "%.1f MiB free" % (free_kib / 1024.0)
        if free_kib < 8192:
            df_status = "FAIL"
            df_summary = "/Plugin free space critical (%s)" % free_text
        elif free_kib < 15360:
            df_status = "WARN"
            df_summary = "/Plugin free space low (%s)" % free_text
        else:
            df_status = "PASS"
            df_summary = "/Plugin space healthy (%s)" % free_text

    status = combine_status([bad_status, crc_status, df_status])
    summary = "%d MTD devices, %d bad blocks; %s; %s" % (
        len(bad),
        sum(bad.values()) if bad else 0,
        crc_summary,
        df_summary,
    )

    detail_parts = [_bad_blocks_detail(bad, names)]
    if total_crc > 0:
        detail_parts.append(
            "JFFS2 Data CRC %s=%d Node CRC=%d other=%d offsets=%s"
            % (
                "notices" if read_time_only else "errors",
                crc_counts["data"],
                crc_counts["node"],
                crc_counts["other"],
                ",".join(crc_offsets) if crc_offsets else "unknown",
            )
        )
    else:
        detail_parts.append("JFFS2 CRC errors: 0")
    if df is not None:
        detail_parts.append(
            "df /Plugin total=%d KiB used=%d KiB available=%d KiB"
            % (df["total_kib"], df["used_kib"], df["available_kib"])
        )
    detail = "; ".join(detail_parts)
    recommendation = (
        "Read-time Data CRC notices during the boot JFFS2 scan are flash-wear "
        "signals, not write/erase failures; re-check after a planned reboot while "
        "bad_blocks stays 0. Keep /Plugin above 15 MiB free for JFFS2 GC. Never "
        "write MTD or clear logs from this diagnostic."
    )
    return make_check(
        "nand_flash_health", "storage", status, summary, detail, recommendation
    )


def _persistence_3b7(sections, tables):
    qd = first_row(tables, "QDCfg")
    owd = field_int(qd, "OwdptsplugindEnable")
    uu = field_int(qd, "QdUUplugindEnable")
    persist = parse_assignments(sections.get("persistence", ""))
    etc_version = persist.get("etc_version", "")
    plugin_version = persist.get("plugin_version", "")
    hook_text = persist.get("hook_count", "")
    hook_count = parse_int(hook_text)
    ssh32_start = persist.get("ssh32_start", "")
    backups = []
    uu_paths = []
    mode = None
    for line in sections.get("persistence", "").splitlines():
        stripped = line.strip()
        if stripped == "ssh32_backups_begin":
            mode = "backups"
            continue
        if stripped == "ssh32_backups_end":
            mode = None
            continue
        if stripped == "uu_paths_begin":
            mode = "uu"
            continue
        if stripped == "uu_paths_end":
            mode = None
            continue
        if mode == "backups" and stripped:
            backups.append(stripped)
        elif mode == "uu" and stripped:
            uu_paths.append(stripped)

    statuses = []
    notes = []
    if owd == 1:
        if hook_count is not None and hook_count >= 1:
            statuses.append("PASS")
            notes.append("hook_count=%d" % hook_count)
        else:
            statuses.append("FAIL")
            notes.append("ssh32 hook missing from /Plugin/owdpts/start.sh")
        if etc_version and plugin_version:
            if etc_version == plugin_version:
                statuses.append("PASS")
                notes.append("versions %s/%s" % (etc_version, plugin_version))
            else:
                statuses.append("WARN")
                etc_tuple = version_tuple(etc_version)
                plugin_tuple = version_tuple(plugin_version)
                if etc_tuple and plugin_tuple and etc_tuple > plugin_tuple:
                    notes.append(
                        "version mismatch %s (etc) > %s (Plugin): overwrite risk"
                        % (etc_version, plugin_version)
                    )
                else:
                    notes.append(
                        "version mismatch %s (etc) != %s (Plugin)"
                        % (etc_version, plugin_version)
                    )
        else:
            statuses.append("WARN")
            notes.append("owdpts .version missing")
        if ssh32_start == "present":
            statuses.append("PASS")
            notes.append("ssh32 start.sh present")
        else:
            statuses.append("WARN")
            notes.append("ssh32 start.sh missing")
        if backups:
            statuses.append("PASS")
            notes.append("ssh32 .orig backups=%d" % len(backups))
        else:
            statuses.append("WARN")
            notes.append("ssh32 .orig backup missing")
    elif owd == 0:
        statuses.append("INFO")
        notes.append("OwdptsplugindEnable=0; legacy self-start disabled")
    else:
        statuses.append("WARN")
        notes.append("QDCfg.OwdptsplugindEnable unavailable")

    if uu == 1:
        statuses.append("INFO")
        notes.append("QdUUplugindEnable=1")
    if uu_paths:
        statuses.append("WARN")
        notes.append("/Plugin/uu* paths=%d (uuplugind cleanup risk)" % len(uu_paths))
    if not uu_paths and uu is not None:
        notes.append("/Plugin/uu* absent")

    status = combine_status(statuses)
    if owd == 1 and hook_count is not None and hook_count >= 1:
        summary = "3B7 self-start chain intact; versions %s/%s" % (
            etc_version or "?",
            plugin_version or "?",
        )
        if uu_paths:
            summary += "; /Plugin/uu* present"
    elif owd == 0:
        summary = "3B7 legacy self-start disabled (OwdptsplugindEnable=0)"
    else:
        summary = "3B7 self-start state incomplete"
    detail = (
        "QDCfg Owdpts=%s QdUU=%s; /etc/.version=%s /Plugin/.version=%s; %s"
        % (
            owd,
            uu,
            etc_version or "missing",
            plugin_version or "missing",
            "; ".join(notes),
        )
    )
    recommendation = (
        "Keep /etc/owdpts and /Plugin/owdpts .version equal; never bump .version to "
        "force a start (the overwrite branch restores /etc and removes the hook). "
        "Retain /Plugin/ssh32/start.sh.orig-* and review /Plugin/uu* before cleanup."
    )
    return make_check(
        "persistence_autostart",
        "persistence",
        status,
        summary,
        detail,
        recommendation,
    )


def _persistence_4b8(sections, tables):
    flags = parse_assignments(sections.get("generation", ""))
    pluginmgr_bin = flag_value(flags, "pluginmgr")
    pluginmgr_path = flags.get("pluginmgr_path") or "unknown"
    lxcmgr_bin = flag_value(flags, "lxcmgr")
    dlspeed_bin = flag_value(flags, "dlspeedplugind")
    ps_entries = parse_ps(sections.get("ps", ""))
    pluginmgr_run = process_running(ps_entries, "pluginmgr")
    lxcmgr_run = process_running(ps_entries, "lxcmgr")
    lxc_start = lxc_start_running(ps_entries)
    dlspeed_run = process_running(ps_entries, "dlspeedplugind")
    lxc = parse_lxc(sections.get("lxc", ""))
    native_running = lxc_native_running(lxc, ps_entries)
    rootfs_ok = lxc_rootfs_overlay(lxc)
    native_state = lxc["info"].get("state") or "unknown"

    qd = first_row(tables, "QDCfg")
    owd = field_int(qd, "OwdptsplugindEnable")
    uu = field_int(qd, "QdUUplugindEnable")
    plugin_rows = tables.get("PluginInfo") or []
    plugin_enabled = sum(1 for row in plugin_rows if field_int(row, "Enable") == 1)
    lxcinfo = first_row(tables, "LXCInfo")
    lxc_db_enable = field_int(lxcinfo, "Enable")
    lxc_db_status = lxcinfo.get("Status") or "?"
    dlspeed_db = first_row(tables, "DLSPEEDPLUGIN")
    dlspeed_enable = field_int(dlspeed_db, "Enable")
    dlspeed_status = dlspeed_db.get("Status") or "?"
    persist = parse_assignments(sections.get("persistence", ""))
    hook_count = parse_int(persist.get("hook_count"))

    healthy = bool(native_running and pluginmgr_run and lxcmgr_run and rootfs_ok)
    status = "PASS" if healthy else "WARN"
    if healthy:
        summary = (
            "4B8 LXC plugin chain healthy: nativeC RUNNING, "
            "pluginmgr/lxcmgr running"
        )
    else:
        summary = (
            "4B8 LXC plugin chain incomplete: nativeC=%s pluginmgr_run=%d "
            "lxcmgr_run=%d rootfs_ok=%d"
            % (
                native_state,
                1 if pluginmgr_run else 0,
                1 if lxcmgr_run else 0,
                1 if rootfs_ok else 0,
            )
        )

    detail = (
        "nativeC state=%s lxc-start=%d rootfs=%s; pluginmgr bin=%s path=%s run=%d; "
        "lxcmgr bin=%s run=%d; lxc-ls=%s; LXCInfo name=%s enable=%s status=%s; "
        "PluginInfo rows=%d enabled=%d (Name/Version/Enable/Status only); "
        "dlspeedplugind bin=%s run=%d DLSPEEDPLUGIN.Enable=%s Status=%s "
        "(process vs DB not 1:1 on 4B8); QDCfg Owdpts=%s QdUU=%s; legacy "
        "/Plugin/owdpts/start.sh hook_count=%s inert on 4B8"
        % (
            native_state,
            1 if lxc_start else 0,
            lxc["rootfs"] or "unknown",
            pluginmgr_bin,
            pluginmgr_path,
            1 if pluginmgr_run else 0,
            lxcmgr_bin,
            1 if lxcmgr_run else 0,
            ",".join(lxc["names"]) or "none",
            lxcinfo.get("LXCName") or "?",
            lxc_db_enable,
            lxc_db_status,
            len(plugin_rows),
            plugin_enabled,
            dlspeed_bin,
            1 if dlspeed_run else 0,
            dlspeed_enable,
            dlspeed_status,
            owd,
            uu,
            hook_count if hook_count is not None else "missing",
        )
    )
    recommendation = (
        "Keep nativeC RUNNING and pluginmgr/lxcmgr started by firmware. The legacy "
        "/Plugin/owdpts/start.sh hook is not executed on 4B8; migrate any custom "
        "autostart to the 4B8 LXC/plugin persistence path (overlay upperdir under "
        "/Plugin/apps) only with explicit approval. Do not treat "
        "DLSPEEDPLUGIN.Enable as the process state."
    )
    return make_check(
        "persistence_autostart",
        "persistence",
        status,
        summary,
        detail,
        recommendation,
    )


def eval_persistence_autostart(sections, tables, generation):
    if generation == "4B8-lxc-pluginmgr":
        return _persistence_4b8(sections, tables)
    if generation == "3B7-legacy-plugind":
        return _persistence_3b7(sections, tables)
    return make_check(
        "persistence_autostart",
        "persistence",
        "WARN",
        "plugin generation not recognized",
        "observed flags: %s" % sanitize_text(sections.get("generation", "")),
        "Inspect /kmodule/bin/owdplugind and /kmodule/bin/pluginmgr read-only.",
    )


def _listener_groups(listeners):
    groups = {}
    for listener in listeners:
        groups.setdefault(listener["port"], []).append(listener)
    return groups


def _zteplus_running(sections):
    """True when an owned zteplus process is visible in `ps`."""
    for entry in parse_ps(sections.get("ps", "")):
        command = entry.get("command", "")
        if "zteplus" in command_basename(command) or "/zteplus" in command:
            return True
    return False


def eval_security_exposure(sections, dropbear_cmdlines):
    listeners = parse_netstat(sections.get("security", ""))
    rules = parse_iptables(sections.get("srvdrop", "")) + parse_iptables(
        sections.get("srvcntrl", "")
    )
    ps_entries = parse_ps(sections.get("ps", ""))
    groups = _listener_groups(listeners)
    fwinput_rules = parse_iptables(sections.get("fwinput", ""))
    devwl_default_drop = any(
        rule["devwl"] and not rule["dports"] and rule["target"] in ("DROP", "REJECT")
        for rule in fwinput_rules
    )

    telnet = groups.get(23, [])
    custom_ports = (8085, 8086)
    custom = {port: groups.get(port, []) for port in custom_ports}
    ssh = groups.get(22, [])
    console = groups.get(9099, [])
    sec_zteplus = sections.get("sec_zteplus", "")
    zteplus_running = _zteplus_running(sections)
    console_owned = bool(console) and (zteplus_running or "ZTEPLUS_SEC_GUARD" in sec_zteplus)

    telnet_status = "WARN" if telnet else "PASS"
    console_status = "PASS"
    if console and not console_owned:
        console_status = "WARN"
    custom_exposed = []
    custom_covered = []
    for port in custom_ports:
        if not custom[port]:
            continue
        if iptables_drops_port(rules, port):
            custom_covered.append(port)
        else:
            custom_exposed.append(port)
    custom_status = "WARN" if custom_exposed else "PASS"

    ssh_classes = {address_class(listener["address"]) for listener in ssh}
    dropbear_lines = [
        value for value in dropbear_cmdlines.values() if DROPBEAR_EXE_RE.search(value)
    ]
    if not ssh:
        ssh_status = "WARN"
        ssh_note = "no :22 listener"
    elif "wildcard" in ssh_classes:
        ssh_status = "FAIL"
        ssh_note = "wildcard :22 bind"
    elif not dropbear_lines:
        ssh_status = "WARN"
        ssh_note = "dropbear cmdline unreadable"
    elif any("-s" not in line.split() for line in dropbear_lines):
        ssh_status = "FAIL"
        ssh_note = "dropbear without -s (password auth possible)"
    else:
        ssh_status = "PASS"
        ssh_note = "key-only -s on non-wildcard bind"

    status = combine_status([telnet_status, custom_status, ssh_status, console_status])
    summary_parts = [
        "telnet:23 %s" % ("open" if telnet else "closed"),
        "8085/8086 %s" % ("unprotected" if custom_exposed else "ok"),
        "9099 %s" % ("owned" if console_owned else ("unprotected" if console else "closed")),
        "ssh %s" % ("key-only" if ssh_status == "PASS" else "check failed"),
    ]
    summary = "; ".join(summary_parts)

    listener_bits = []
    for port in (22, 23, 8085, 8086, 9099):
        if groups.get(port):
            classes = sorted({address_class(item["address"]) for item in groups[port]})
            listener_bits.append(
                "%d=%d(%s)" % (port, len(groups[port]), "+".join(classes))
            )
    if not listener_bits:
        listener_bits.append("none parsed")
    telnetd_count = sum(1 for item in ps_entries if item["command"] == "telnetd")
    httpd_count = sum(1 for item in ps_entries if item["command"] == "httpd")
    fwinput_note = (
        "fwinput devwl default DROP=yes (guest/Wi-Fi isolated path blocked; "
        "8085/8086 are LAN wildcard listeners)"
        if devwl_default_drop
        else "fwinput devwl default DROP=no (guest path unconfirmed)"
    )
    detail = (
        "listeners: %s; srvdrop -A rules=%d, srvcntrl -A rules=%d, "
        "fwinput -A rules=%d; 8085/8086 covered=%s exposed=%s; "
        "9099=%s; %s; ssh %s; telnetd process=%d httpd process=%d"
        % (
            ", ".join(listener_bits),
            len(parse_iptables(sections.get("srvdrop", ""))),
            len(parse_iptables(sections.get("srvcntrl", ""))),
            len(fwinput_rules),
            ",".join(str(port) for port in custom_covered) or "none",
            ",".join(str(port) for port in custom_exposed) or "none",
            ("owned by running zteplus/ZTEPLUS_SEC_GUARD" if console_owned
             else ("unprotected listener" if console else "closed")),
            fwinput_note,
            ssh_note,
            telnetd_count,
            httpd_count,
        )
    )
    recommendation = (
        "Block :23 on LAN/WAN, keep :9099 behind ZTEPLUS_SEC_GUARD (or loopback/LAN "
        "only), add explicit DROP rules for 8085/8086 on guest/WAN paths (Track 07 "
        "blind spot), and keep dropbear bound to specific LAN/loopback addresses "
        "with -s. 8085/8086 remain LAN wildcard listeners; only the guest side is "
        "covered by the fwinput devwl default DROP. Apply firewall changes only in "
        "an approved maintenance window."
    )
    return make_check(
        "security_exposure", "security", status, summary, detail, recommendation
    )


def _mem_status(avail_kib):
    if avail_kib is None:
        return "WARN", "MemAvailable unavailable"
    mib = avail_kib / 1024.0
    if avail_kib < 65536:
        return "FAIL", "MemAvailable critical (%.1f MiB)" % mib
    if avail_kib < 131072:
        return "WARN", "MemAvailable low (%.1f MiB)" % mib
    return "PASS", "MemAvailable healthy (%.1f MiB)" % mib


def _conntrack_status(count, maximum):
    if count is None or maximum is None or maximum <= 0:
        return "WARN", "conntrack counters unavailable", None
    percent = count * 100.0 / maximum
    if percent > 80.0:
        return "FAIL", "conntrack usage %.1f%%" % percent, percent
    if percent > 60.0:
        return "WARN", "conntrack usage %.1f%%" % percent, percent
    return "PASS", "conntrack usage %.1f%%" % percent, percent


def eval_runtime_resources(sections):
    meminfo = parse_meminfo(sections.get("runtime", ""))
    avail = meminfo.get("memavailable")
    if avail is None:
        avail = meminfo.get("memfree")
    swap_total = meminfo.get("swaptotal")

    ct_lines = [
        line.strip()
        for line in sections.get("conntrack", "").splitlines()
        if line.strip()
    ]
    ct_count = parse_int(ct_lines[0]) if len(ct_lines) >= 1 else None
    ct_max = parse_int(ct_lines[1]) if len(ct_lines) >= 2 else None

    ffe = parse_ffe(sections.get("ffe", ""))
    softirqs = parse_softirqs(sections.get("softirqs", ""))

    mem_status, mem_summary = _mem_status(avail)
    ct_status, ct_summary, ct_percent = _conntrack_status(ct_count, ct_max)

    overflow = ffe.get("overflow_cnt")
    if overflow is None:
        ffe_status = "INFO"
        ffe_summary = "FFE overflow count unavailable"
    elif overflow > 0:
        ffe_status = "WARN"
        ffe_summary = "FFE overflow_cnt=%d" % overflow
    else:
        ffe_status = "PASS"
        ffe_summary = "FFE overflow_cnt=0"

    if softirqs.get("CPU0") is not None and softirqs.get("CPU1") is not None:
        total = softirqs["CPU0"] + softirqs["CPU1"]
        share = (softirqs["CPU0"] * 100.0 / total) if total else 0.0
        softirq_status = "INFO"
        softirq_summary = "NET_RX CPU0 share %.1f%%" % share
    else:
        softirq_status = "INFO"
        softirq_summary = "NET_RX per-CPU data unavailable"

    status = combine_status([mem_status, ct_status, ffe_status, softirq_status])
    summary = "%s; %s; %s" % (mem_summary, ct_summary, ffe_summary)

    detail_parts = []
    if avail is not None:
        detail_parts.append(
            "MemAvailable=%d kB (%.1f MiB), SwapTotal=%s kB"
            % (avail, avail / 1024.0, swap_total if swap_total is not None else "?")
        )
    else:
        detail_parts.append("MemAvailable unavailable")
    if ct_percent is not None:
        detail_parts.append(
            "conntrack=%d/%d (%.1f%%), FFE max flow=%s"
            % (
                ct_count,
                ct_max,
                ct_percent,
                ffe.get("max_flow", "unknown"),
            )
        )
    else:
        detail_parts.append("conntrack counters unavailable")
    detail_parts.append(
        "FFE overflow_cnt=%s curr=%s high_wm=%s"
        % (
            ffe.get("overflow_cnt", "?"),
            ffe.get("curr", "?"),
            ffe.get("high_wm", "?"),
        )
    )
    if softirqs:
        cpu0 = softirqs.get("CPU0")
        cpu1 = softirqs.get("CPU1")
        if cpu0 is not None and cpu1 is not None:
            total = cpu0 + cpu1
            share = (cpu0 * 100.0 / total) if total else 0.0
            detail_parts.append(
                "NET_RX CPU0=%d CPU1=%d CPU0 share=%.1f%%" % (cpu0, cpu1, share)
            )
        else:
            detail_parts.append("NET_RX per-CPU data unavailable")
    detail = "; ".join(detail_parts)
    if ct_max is not None:
        ffe_max = ffe.get("max_flow")
        if ffe_max is not None:
            ct_note = (
                "Current conntrack limit is %d while FFE max flow is %s."
                % (ct_max, ffe_max)
            )
        else:
            ct_note = "Current conntrack limit is %d." % ct_max
    else:
        ct_note = "Verify nf_conntrack_max and FFE max flow on this model."
    recommendation = (
        "No swap is configured; keep MemAvailable above 128 MiB. %s "
        "Watch overflow_cnt and CPU0 NET_RX share during load."
        % ct_note
    )
    return make_check(
        "runtime_resources_ffe",
        "runtime",
        status,
        summary,
        detail,
        recommendation,
    )


def eval_csp_routing(sections):
    rules = parse_ip_rule(sections.get("iprule", ""))
    conflicts = reserved_conflicts(rules)
    owned = []
    if _zteplus_running(sections):
        owned = [c for c in conflicts if c in ("table 1000", "fwmark 0x100000", "pref 100")]
        conflicts = [c for c in conflicts if c not in owned]
    if not rules:
        status = "WARN"
        summary = "ip rule output unavailable"
        detail = "parsed 0 rules; reserved pref 100, table 1000, fwmark 0x100000"
        recommendation = "Re-run with uid 0 and verify `ip rule show` is available."
    elif conflicts:
        status = "WARN"
        summary = "reserved CSP routing space occupied: %s" % ", ".join(conflicts)
        detail = (
            "parsed %d rules; reserved pref=100 table=1000 fwmark=0x100000; "
            "conflicts=%s" % (len(rules), ",".join(conflicts))
        )
        recommendation = (
            "Do not reuse pref 100, table 1000 or fwmark 0x100000. Re-validate the "
            "Track 06/10 reserved range before adding any policy route."
        )
    elif owned:
        status = "PASS"
        summary = ("reserved routing space owned by running zteplus (%s)"
                   % ", ".join(owned))
        detail = (
            "parsed %d rules; reserved pref=100 table=1000 fwmark=0x100000; "
            "owned=%s; foreign_conflicts=none" % (len(rules), ",".join(owned))
        )
        recommendation = (
            "Owned zteplus TUN reservation is expected while the service runs; "
            "it must disappear after restore-stock."
        )
    else:
        status = "PASS"
        summary = "reserved routing space free (pref 100 / table 1000 / fwmark 0x100000)"
        detail = (
            "parsed %d rules; reserved pref=100 table=1000 fwmark=0x100000; "
            "conflicts=none" % len(rules)
        )
        recommendation = (
            "Keep pref 100, table 1000 and fwmark 0x100000 free; use the approved "
            "lab-validated rule shape only."
        )
    return make_check(
        "csp_routing_coexistence",
        "network",
        status,
        summary,
        detail,
        recommendation,
    )


def eval_readonly_guard(sections):
    before = parse_df(sections.get("df_before", ""))
    after = parse_df(sections.get("df_after", ""))
    if before is None or after is None:
        return make_check(
            "readonly_guard",
            "safety",
            "INFO",
            "zero-write guard unavailable",
            "/Plugin df before/after could not be parsed.",
            "No action; re-run with uid 0 to enable the guard.",
        )
    if before["used_kib"] == after["used_kib"]:
        status = "PASS"
        summary = (
            "zero writes: /Plugin used %d -> %d KiB"
            % (before["used_kib"], after["used_kib"])
        )
        recommendation = "No action; the read-only probe did not change /Plugin usage."
    else:
        status = "FAIL"
        summary = (
            "unexpected /Plugin usage change: %d -> %d KiB"
            % (before["used_kib"], after["used_kib"])
        )
        recommendation = (
            "Stop and investigate; this tool issues only read-only commands, so "
            "external activity may have written to /Plugin."
        )
    detail = (
        "before used=%d KiB available=%d KiB; after used=%d KiB available=%d KiB"
        % (
            before["used_kib"],
            before["available_kib"],
            after["used_kib"],
            after["available_kib"],
        )
    )
    return make_check(
        "readonly_guard", "safety", status, summary, detail, recommendation
    )


def build_live_checks(sections, dropbear_cmdlines):
    tables = live_config_tables(sections)
    flags = parse_assignments(sections.get("generation", ""))
    soft_version, _backup_version, _states = parse_verinfo(sections.get("verinfo", ""))
    generation = detect_generation(soft_version, flags)
    checks = [
        eval_firmware_ab_slots(sections),
        eval_autoupgrade(tables),
        eval_nand_flash(sections),
        eval_persistence_autostart(sections, tables, generation),
        eval_security_exposure(sections, dropbear_cmdlines),
        eval_runtime_resources(sections),
        eval_csp_routing(sections),
        make_check(
            "offline_config_audit",
            "config",
            "INFO",
            "not applicable in live mode",
            "Use --offline-config <config.xml|config.bin> for the offline DB audit.",
            "",
        ),
        eval_readonly_guard(sections),
    ]
    return checks


def _live_only_check(cid, category, description):
    return make_check(
        cid,
        category,
        "INFO",
        "not available in offline mode",
        "%s requires --live read-only SSH." % description,
        "Run --live on the device for this check.",
    )


def eval_security_offline(tables):
    telnet = first_row(tables, "TelnetCfg")
    enabled = field_int(telnet, "TS_Enable")
    lan = field_int(telnet, "Lan_Enable")
    port = field_int(telnet, "TS_Port")
    if not telnet or enabled is None:
        return make_check(
            "security_exposure",
            "security",
            "WARN",
            "TelnetCfg missing from offline config",
            "Only TS_Enable/Lan_Enable/TS_Port are read; the password field is never read.",
            "Verify the backup contains a complete TelnetCfg table.",
        )
    if enabled != 0:
        status = "WARN"
        summary = "Telnet enabled in config (TS_Enable=%s TS_Port=%s)" % (enabled, port)
    else:
        status = "PASS"
        summary = "Telnet disabled in config (TS_Enable=0)"
    detail = (
        "TelnetCfg TS_Enable=%s Lan_Enable=%s TS_Port=%s; the password field is "
        "never read or retained." % (enabled, lan, port)
    )
    recommendation = (
        "Keep TelnetCfg.TS_Enable=0 and block :23 at the firewall; LAN Telnet is a "
        "known exposure on this platform."
    )
    return make_check(
        "security_exposure", "security", status, summary, detail, recommendation
    )


def eval_persistence_offline(tables):
    qd = first_row(tables, "QDCfg")
    if not qd:
        return make_check(
            "persistence_autostart",
            "persistence",
            "WARN",
            "QDCfg missing from offline config",
            "Offline mode can only inspect QDCfg; hook files require --live.",
            "Verify the backup contains a complete QDCfg table.",
        )
    values = [
        ("OwdptsplugindEnable", field_int(qd, "OwdptsplugindEnable")),
        ("QdUUplugindEnable", field_int(qd, "QdUUplugindEnable")),
        ("YbbPlugindEnable", field_int(qd, "YbbPlugindEnable")),
        ("OwjdxbPlugindEnable", field_int(qd, "OwjdxbPlugindEnable")),
    ]
    enabled = [name for name, value in values if value == 1]
    if enabled:
        status = "INFO"
        summary = "plugin switches enabled: %s" % ", ".join(enabled)
    else:
        status = "PASS"
        summary = "all four plugin switches are 0"
    detail = (
        "QDCfg %s; filesystem hook checks require --live."
        % " ".join("%s=%s" % (name, value) for name, value in values)
    )
    recommendation = (
        "Review plugin switches and use --live to verify /Plugin/owdpts and "
        "/Plugin/ssh32 hook files."
    )
    return make_check(
        "persistence_autostart",
        "persistence",
        status,
        summary,
        detail,
        recommendation,
    )


def is_xml_blob(blob):
    stripped = blob.lstrip(b"\xef\xbb\xbf \t\r\n")
    return stripped.startswith(b"<")


def load_offline_config(path):
    try:
        with open(path, "rb") as handle:
            blob = handle.read()
    except OSError as exc:
        raise OfflineError("cannot read config file (%s)" % type(exc).__name__)
    name = os.path.basename(path)
    if is_xml_blob(blob):
        try:
            text = blob.decode("utf-8", "replace")
        except Exception as exc:
            raise OfflineError("config XML decode failed (%s)" % type(exc).__name__)
        return text, "xml", len(blob), len(blob), name
    try:
        import zte_cfg

        key_str, iv_str = zte_cfg.discover_key(blob)
        xml, _chunk, _plain_size = zte_cfg.decode(blob, key_str, iv_str)
    except Exception as exc:
        raise OfflineError("config container decode failed (%s)" % type(exc).__name__)
    try:
        text = xml.decode("utf-8", "replace")
    except Exception as exc:
        raise OfflineError("decoded XML decode failed (%s)" % type(exc).__name__)
    return text, "bin", len(blob), len(xml), name


def collect_offline_report(path):
    text, fmt, size_bytes, xml_bytes, name = load_offline_config(path)
    tables = parse_tables(text, OFFLINE_WHITELIST)
    if not tables:
        raise OfflineError("no allowlisted DB tables found in config")
    field_total = sum(
        len(row) for rows in tables.values() for row in rows
    )
    checks = [
        _live_only_check(
            "firmware_ab_slots", "firmware", "A/B slot and generation probe"
        ),
        eval_autoupgrade(tables),
        _live_only_check(
            "nand_flash_health", "storage", "NAND/JFFS2 and /Plugin space probe"
        ),
        eval_persistence_offline(tables),
        eval_security_offline(tables),
        _live_only_check(
            "runtime_resources_ffe",
            "runtime",
            "memory/conntrack/FFE/softirq probe",
        ),
        _live_only_check(
            "csp_routing_coexistence", "network", "ip rule coexistence probe"
        ),
        make_check(
            "offline_config_audit",
            "config",
            "PASS",
            "%s decoded in memory; %d audited tables" % (name, len(tables)),
            "format=%s bytes=%d xml_bytes=%d audited_tables=%d "
            "whitelisted_fields=%d; non-allowlisted fields were never retained"
            % (fmt, size_bytes, xml_bytes, len(tables), field_total),
            "Use --live for firmware, NAND, runtime and firewall checks.",
        ),
        make_check(
            "readonly_guard",
            "safety",
            "INFO",
            "offline mode: no device access",
            "No SSH command was executed; the config file was decoded in memory only.",
            "",
        ),
    ]
    return {
        "tool": TOOL,
        "version": VERSION,
        "mode": "offline",
        "generated_utc": utc_now(),
        "source": {
            "name": name,
            "format": fmt,
            "bytes": size_bytes,
            "xml_bytes": xml_bytes,
        },
        "summary": summarize(checks),
        "checks": checks,
    }


def collect_dropbear_cmdlines(args, pids):
    if not pids:
        return {}
    safe_pids = [str(pid) for pid in pids if isinstance(pid, int) and pid > 0]
    if not safe_pids:
        return {}
    script = [
        "for p in %s" % " ".join(safe_pids),
        "do",
        '  echo "@@$p"',
        "  cat /proc/$p/cmdline 2>/dev/null",
        "  echo",
        "done",
        "exit 0",
        "",
    ]
    text = run_ssh(args, "\n".join(script))
    result = {}
    current = None
    buffer = []
    for line in text.splitlines():
        if line.startswith("@@"):
            if current is not None:
                result[current] = " ".join(buffer).replace("\x00", " ")
            current = line[2:].strip()
            buffer = []
        elif current is not None:
            buffer.append(line.replace("\x00", " "))
    if current is not None:
        result[current] = " ".join(buffer).replace("\x00", " ")
    return result


def _ssh_argv(args):
    connect = max(5, min(8, args.timeout))
    return [
        "ssh",
        "-i",
        args.ssh_key,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        "UserKnownHostsFile=" + args.known_hosts,
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=%d" % connect,
        "%s@%s" % (args.ssh_user, args.host),
        "sh -s",
    ]


def _transient_ssh_error(stderr):
    lowered = (stderr or "").lower()
    return any(
        marker in lowered
        for marker in (
            "banner exchange",
            "connection timed out",
            "connection reset",
            "kex_exchange_identification",
        )
    )


def run_ssh(args, script, timeout=None):
    command = _ssh_argv(args)
    timeout = timeout or args.timeout
    payload = script.encode("utf-8")
    last_error = ""
    for attempt in (0, 1):
        try:
            proc = subprocess.run(
                command,
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except FileNotFoundError:
            raise LiveError("ssh executable not found")
        except subprocess.TimeoutExpired:
            raise LiveError("SSH read-only probe timed out after %d s" % timeout)
        stderr = proc.stderr.decode("utf-8", "replace")
        if proc.returncode == 0:
            return proc.stdout.decode("utf-8", "replace")
        last_error = stderr
        if attempt == 0 and proc.returncode == 255 and _transient_ssh_error(stderr):
            time.sleep(1.0)
            continue
        break
    reason = sanitize_text(last_error.splitlines()[-1]) if last_error.strip() else "no stderr"
    raise LiveError("SSH read-only probe failed (exit %d): %s" % (proc.returncode, reason))


def collect_live_report(args):
    text = run_ssh(args, LIVE_SCRIPT)
    sections = parse_sections(text)
    missing = EXPECTED_SECTIONS - set(sections)
    if missing:
        raise LiveError(
            "incomplete read-only probe output (missing %d sections)" % len(missing)
        )
    uid = None
    for line in sections.get("meta", "").splitlines():
        candidate = parse_int(line.strip())
        if candidate is not None:
            uid = candidate
            break
    if uid != 0:
        raise LiveError("remote uid is %s, expected 0" % uid)
    ps_entries = parse_ps(sections.get("ps", ""))
    dropbear_pids = find_dropbear_pids(
        ps_entries, sections.get("dropbear_pids", "")
    )
    cmdlines = collect_dropbear_cmdlines(args, dropbear_pids)
    checks = build_live_checks(sections, cmdlines)
    return {
        "tool": TOOL,
        "version": VERSION,
        "mode": "live",
        "generated_utc": utc_now(),
        "target": {"host": args.host, "uid": uid},
        "summary": summarize(checks),
        "checks": checks,
    }


def _error_report(mode, args, check):
    checks = [check]
    report = {
        "tool": TOOL,
        "version": VERSION,
        "mode": mode,
        "generated_utc": utc_now(),
        "summary": summarize(checks),
        "checks": checks,
    }
    if mode == "live":
        report["target"] = {"host": args.host}
    elif getattr(args, "offline_config", None):
        report["source"] = {"name": os.path.basename(args.offline_config)}
    return report


def render_text(report):
    lines = []
    header = "%s %s | mode=%s" % (report["tool"], report["version"], report["mode"])
    if report["mode"] == "live":
        header += " | host=%s" % report.get("target", {}).get("host", "?")
    else:
        header += " | source=%s" % report.get("source", {}).get("name", "?")
    lines.append(header)
    lines.append("generated: %s" % report["generated_utc"])
    lines.append("")
    lines.append("%-30s %-12s %-6s %s" % ("ID", "CATEGORY", "STATUS", "SUMMARY"))
    lines.append("-" * 110)
    for check in report["checks"]:
        summary_lines = textwrap.wrap(
            check["summary"], width=58, break_long_words=False
        ) or [""]
        lines.append(
            "%-30s %-12s %-6s %s"
            % (
                check["id"][:30],
                check["category"][:12],
                check["status"],
                summary_lines[0],
            )
        )
        for extra in summary_lines[1:]:
            lines.append("%-30s %-12s %-6s %s" % ("", "", "", extra))
        if check["detail"]:
            for wrapped in textwrap.wrap(
                "detail: " + check["detail"], width=110, break_long_words=False
            ):
                lines.append("  " + wrapped)
        if check["recommendation"]:
            for wrapped in textwrap.wrap(
                "fix: " + check["recommendation"], width=110, break_long_words=False
            ):
                lines.append("  " + wrapped)
    summary = report["summary"]
    lines.append("")
    lines.append(
        "summary: PASS=%d WARN=%d FAIL=%d INFO=%d overall=%s exit=%s"
        % (
            summary.get("PASS", 0),
            summary.get("WARN", 0),
            summary.get("FAIL", 0),
            summary.get("INFO", 0),
            summary.get("overall", "?"),
            summary.get("exit_code", "?"),
        )
    )
    return "\n".join(lines)


def render_json(report):
    return json.dumps(report, ensure_ascii=True, indent=2)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Read-only BE5100 health and security check."
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="probe the device over read-only SSH (default when --offline-config is absent)",
    )
    parser.add_argument(
        "--offline-config",
        metavar="PATH",
        help="parse a backup config.xml or config.bin in memory (no device access)",
    )
    parser.add_argument("--host", default="192.168.5.1")
    parser.add_argument("--ssh-user", default=os.environ.get("ROUTER_SSH_USER", "root"))
    parser.add_argument(
        "--ssh-key", default=os.path.join(ROOT, "keys", "be5100_ed25519")
    )
    parser.add_argument(
        "--known-hosts", default=os.path.join(ROOT, "keys", "known_hosts")
    )
    parser.add_argument("--timeout", type=int, default=20)
    parser.add_argument("--json", action="store_true", help="emit sanitized JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="return non-zero when any WARN is present (default: only FAIL)",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0:
        parser.error("--timeout must be positive")
    if args.offline_config and args.live:
        parser.error("--live and --offline-config are mutually exclusive")
    if args.offline_config:
        try:
            report = collect_offline_report(args.offline_config)
        except OfflineError as exc:
            report = _error_report(
                "offline",
                args,
                make_check(
                    "offline_config_audit",
                    "config",
                    "FAIL",
                    "offline config audit failed",
                    str(exc),
                    "Provide config.xml or config.bin produced by tools/backup.py.",
                ),
            )
        except Exception as exc:  # never leak a traceback or local paths
            report = _error_report(
                "offline",
                args,
                make_check(
                    "offline_config_audit",
                    "config",
                    "FAIL",
                    "offline config audit failed",
                    "unexpected error (%s)" % type(exc).__name__,
                    "Provide config.xml or config.bin produced by tools/backup.py.",
                ),
            )
    else:
        try:
            report = collect_live_report(args)
        except LiveError as exc:
            report = _error_report(
                "live",
                args,
                make_check(
                    "live_connection",
                    "transport",
                    "FAIL",
                    "live read-only probe failed",
                    str(exc),
                    "Verify the SSH key, known_hosts and LAN reachability. "
                    "Do not modify router network/firewall settings to work around it.",
                ),
            )
        except Exception as exc:  # never leak a traceback or local paths
            report = _error_report(
                "live",
                args,
                make_check(
                    "live_connection",
                    "transport",
                    "FAIL",
                    "live read-only probe failed",
                    "unexpected error (%s)" % type(exc).__name__,
                    "Verify the SSH key, known_hosts and LAN reachability. "
                    "Do not modify router network/firewall settings to work around it.",
                ),
            )
    exit_code = compute_exit_code(report["checks"], args.strict)
    report["summary"]["exit_code"] = exit_code
    if args.json:
        print(render_json(report))
    else:
        print(render_text(report))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
