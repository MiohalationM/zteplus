"""Offline unit tests for tools/health_check.py.

No test touches the router.  All live-probe fixtures are synthetic strings.
"""
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import health_check  # noqa: E402
import zte_cfg  # noqa: E402

SECRET_TLSPW = "FAKE_TLSPW_DO_NOT_LEAK_7Q"
SECRET_TELNET = "FAKE_TELNET_PASSWORD_DO_NOT_LEAK_9R"
SECRET_PSK = "FAKE_WIFI_PSK_DO_NOT_LEAK_5S"
SECRET_SN = "FAKE_SN_DO_NOT_LEAK_1234567890"
SECRET_MAC = ":".join(["02"] * 6)  # locally generated, never a real device MAC
SECRET_STARTCMD = "FAKE_STARTCMD_DO_NOT_LEAK_3T"
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")

SECRET_VALUES = (
    SECRET_TLSPW,
    SECRET_TELNET,
    SECRET_PSK,
    SECRET_SN,
    SECRET_MAC,
    SECRET_STARTCMD,
)
SECRET_FIELD_NAMES = (
    "TLSPW",
    "TS_UPwd",
    "PreSharedKey",
    "SerialNumber",
    "MACAddress",
    "StartCMD",
    "Password",
    "Username",
)


def make_tbl(name, fields, rows=None):
    if rows is None:
        rows = [fields]
    lines = ['<Tbl name="%s" RowCount="%d">' % (name, len(rows))]
    for index, row in enumerate(rows):
        lines.append('<Row No="%d">' % index)
        for key, value in row.items():
            lines.append('  <DM name="%s" val="%s"/>' % (key, value))
        lines.append("</Row>")
    lines.append("</Tbl>")
    return "\n".join(lines)


def make_meminfo(available_kib, swap_kib=0):
    return "\n".join(
        [
            "MemTotal:         422640 kB",
            "MemFree:          138896 kB",
            "MemAvailable:     %d kB" % available_kib,
            "SwapTotal:        %d kB" % swap_kib,
            "SwapFree:         0 kB",
        ]
    )


BASE_DF = "\n".join(
    [
        "Filesystem           1024-blocks    Used Available Use% Mounted on",
        "/dev/mtdblock10             30720         6304        24416  21% /Plugin",
        "/dev/mtdblock4               2048          496         1552  24% /usercfg",
    ]
)

BASE_MEMINFO = make_meminfo(257940)

BASE_FFE = """version:3.6.6
enable:1
max flow:40000
curr:152
high_wm:37500
overflow_cnt:0
timeout:45000 msec
npuinfo:
    enable:1
    npuflowcnt:107
"""

BASE_SOFTIRQS = """                    CPU0       CPU1
          HI:     932661       1419
       TIMER:    3725490    2613076
      NET_TX:          1      22338
      NET_RX:   17845468     124889
       BLOCK:       1403       5211
"""

BASE_IPRULE = """0:\tfrom all lookup local
1:\tfrom all lookup table.csp_lan
2:\tfrom all fwmark 0xfe prohibit
20001:\tfrom all fwmark 0xa lookup table.DEV.IP.IF1
20002:\tfrom all fwmark 0xa lookup table.DEV.IP.IF1 prohibit
32760:\tfrom all lookup 90
32766:\tfrom all lookup main
32767:\tfrom all lookup default
"""

BASE_NETSTAT = """Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:23              0.0.0.0:*               LISTEN
tcp        0      0 ::%4:23                 :::*                    LISTEN
tcp        0      0 0.0.0.0:8085            0.0.0.0:*               LISTEN
tcp        0      0 ::%2:8085               :::*                    LISTEN
tcp        0      0 0.0.0.0:8086            0.0.0.0:*               LISTEN
tcp        0      0 192.168.5.1:22          0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.1:22            0.0.0.0:*               LISTEN
"""

BASE_SRVDROP = """-N srvdrop
-A srvdrop -p tcp -m tcp --dport 80 -m devwl -j DROP
-A srvdrop -p tcp -m tcp --dport 23 -m devwl -j DROP
-A srvdrop -p tcp -m tcp --dport 443 -m devwl -j DROP
"""

BASE_SRVCNTRL = """-N srvcntrl
-A srvcntrl -p tcp -m physdev --physdev-in wlan1 -m tcp --dport 22 -j DROP
-A srvcntrl -p tcp -m physdev --physdev-in wlan1 -m tcp --dport 23 -j DROP
-A srvcntrl -p tcp -m physdev --physdev-in wlan1 -m tcp --dport 443 -j DROP
"""

BASE_PS = """  PID USER       VSZ      RSS   STAT  CPU  COMMAND
  922  router  2400     1396  S    <0>  ld-linux.so.3
  783  router 16936     2460  S    <0>  telnetd
  782  router 23888     9672  S    <0>  httpd
 2013  router  4412     2072  S    <0>  sh
"""

BASE_PERSISTENCE = """etc_version=2.3.16
plugin_version=2.3.16
hook_count=2
ssh32_start=present
ssh32_backups_begin
/Plugin/ssh32/start.sh.orig-20261212
ssh32_backups_end
uu_paths_begin
/Plugin/uuplugin
uu_paths_end
"""

BASE_VERINFO = """V1.0.0.3B7.8000
---versionstates
curverBootStartPhyAddr: 0x00800000
currentverphyaddr: 0x00980000
curverSerialNumber: 0x00000003
curverIsBad: 0x00000000
backverSerialNumber: 0x00000003
backverIsBad: 0x00000000
maxversionum: 0x00000003
"""

BASE_SECTIONS = {
    "meta": "0",
    "verinfo": BASE_VERINFO,
    "generation": "owdplugind=1\npluginmgr=0\ndlspeedplugind=0\nlxcmgr=0\nlxc_dir=0",
    "cfg_cloudserver": make_tbl(
        "CloudServer",
        {
            "AutoUpgrade": "0",
            "ScheduledUpgrade": "1",
            "StartTime": "020000",
            "EndTime": "050000",
            "TLSPW": SECRET_TLSPW,
        },
    ),
    "cfg_timeupgrade": make_tbl(
        "TimeUpgrade",
        {
            "StartTime": "020000",
            "EndTime": "050000",
            "TimerSwitch": "0",
        },
    ),
    "cfg_upgrade": make_tbl("Upgrade", {"UpgradeUserCfgEn": "0"}),
    "cfg_qdcfg": make_tbl(
        "QDCfg",
        {
            "QdUUplugindEnable": "1",
            "OwdptsplugindEnable": "1",
            "YbbPlugindEnable": "0",
            "OwjdxbPlugindEnable": "0",
        },
    ),
    "cfg_telnetcfg": make_tbl(
        "TelnetCfg",
        {
            "TS_Enable": "1",
            "Lan_Enable": "1",
            "TS_Port": "23",
            "TS_UPwd": SECRET_TELNET,
        },
    ),
    "cfg_devplugininfo": "",
    "nand": "\n".join(
        [
            "/sys/class/mtd/mtd0/bad_blocks=0",
            "/sys/class/mtd/mtd1/bad_blocks=0",
            "/sys/class/mtd/mtd10/bad_blocks=0",
        ]
    ),
    "nand_names": "\n".join(
        [
            "/sys/class/mtd/mtd0/name=whole flash",
            "/sys/class/mtd/mtd1/name=bootloader",
            "/sys/class/mtd/mtd10/name=Plugin",
        ]
    ),
    "dmesg": "",
    "df_before": BASE_DF,
    "df_after": BASE_DF,
    "persistence": BASE_PERSISTENCE,
    "security": BASE_NETSTAT,
    "srvdrop": BASE_SRVDROP,
    "srvcntrl": BASE_SRVCNTRL,
    "ps": BASE_PS,
    "runtime": BASE_MEMINFO,
    "conntrack": "2242\n20000",
    "ffe": BASE_FFE,
    "softirqs": BASE_SOFTIRQS,
    "iprule": BASE_IPRULE,
    "end": "",
}

BASE_DROPBEAR = {
    "922": "/lib/ld-linux.so.3 --library-path /kmodule/lib "
    "/Plugin/ssh32/dropbear -r /Plugin/ssh32/host_ed25519 "
    "-p 192.168.5.1:22 -p 127.0.0.1:22 -s -P /var/run/dropbear.pid"
}

BASE_VERINFO_4B8 = """V1.0.0.4B8.8000
---othersoft
V1.0.0.3B7.8000
---versionstates
curverBootStartPhyAddr: 0x00800000
curverSerialNumber: 0x00000004
curverIsBad: 0x00000000
backverSerialNumber: 0x00000003
backverIsBad: 0x00000000
maxversionum: 0x00000004
"""

BASE_GENERATION_4B8 = """owdplugind=0
pluginmgr=1
pluginmgr_path=/lxc/lxclower/bin/pluginmgr
dlspeedplugind=1
lxcmgr=1
lxc_dir=1
"""

BASE_LXC_4B8 = """nativeC
---lxc-info
Name:           nativeC
State:          RUNNING
PID:            745
---rootfs
lxc.rootfs.path = overlayfs:/lxc/lxclower:/apps/apps
"""

BASE_PS_4B8 = """  PID USER       VSZ      RSS   STAT  CPU  COMMAND
    1  router  4416    1948  S    <1>  init
  716  router 19044    2516  S    <0>  telnetd
  721  router 21200    2712  S    <1>  dlspeedplugind
  722  router 19152    2544  S    <0>  lxcmgr
  743  router 11176    2156  S    <1>  lxc-start -n nativeC -f /lxc/nativeC.conf
  745  router  3632    1456  S    <1>  init
  763  router 41556    4208  S    <0>  pluginmgr
 1782  router  2400    1396  S    <0>  ld-linux.so.3
"""

BASE_FWINPUT = """-N fwinput
-A fwinput -m devwl -m state --state RELATED,ESTABLISHED -j ACCEPT
-A fwinput -m devwl -j DROP
"""

PLUGIN_ROWS_4B8 = [
    {
        "Name": "",
        "Version": "11.0.8",
        "Enable": "1",
        "Status": "2",
        "Password": SECRET_TLSPW,
        "Username": "fake-plugin-user",
        "URL": "http://example.invalid",
        "StartCMD": SECRET_STARTCMD,
    },
    {
        "Name": "",
        "Version": "2.3.16",
        "Enable": "1",
        "Status": "2",
        "Password": SECRET_TLSPW,
        "StartCMD": SECRET_STARTCMD,
    },
]


def sections_4b8(**overrides):
    sections = make_sections(
        verinfo=BASE_VERINFO_4B8,
        generation=BASE_GENERATION_4B8,
        lxc=BASE_LXC_4B8,
        cfg_plugininfo=make_tbl("PluginInfo", {}, rows=PLUGIN_ROWS_4B8),
        cfg_lxcinfo=make_tbl(
            "LXCInfo",
            {
                "LXCName": "nativeC",
                "Enable": "1",
                "Status": "Up",
                "ConfFile": "/lxc/nativeC.conf",
            },
        ),
        cfg_dlspeedplugin=make_tbl(
            "DLSPEEDPLUGIN", {"Enable": "0", "Status": "0"}
        ),
        fwinput=BASE_FWINPUT,
        ps=BASE_PS_4B8,
        dropbear_pids="1782",
    )
    sections.update(overrides)
    return sections


def make_sections(**overrides):
    sections = dict(BASE_SECTIONS)
    sections.update(overrides)
    return sections


def checks_by_id(checks):
    return {check["id"]: check for check in checks}


def build_config_xml(
    auto=0,
    scheduled=1,
    timer=0,
    user_cfg=0,
    ts_enable=1,
    lan_enable=1,
    owd=0,
    uu=1,
    plugin_rows=None,
):
    parts = ["<DB>"]
    parts.append(
        make_tbl(
            "CloudServer",
            {
                "AutoUpgrade": str(auto),
                "ScheduledUpgrade": str(scheduled),
                "StartTime": "020000",
                "EndTime": "050000",
                "TLSPW": SECRET_TLSPW,
            },
        )
    )
    parts.append(
        make_tbl(
            "TimeUpgrade",
            {
                "StartTime": "020000",
                "EndTime": "050000",
                "TimerSwitch": str(timer),
            },
        )
    )
    parts.append(make_tbl("Upgrade", {"UpgradeUserCfgEn": str(user_cfg)}))
    parts.append(
        make_tbl(
            "TelnetCfg",
            {
                "TS_Enable": str(ts_enable),
                "Lan_Enable": str(lan_enable),
                "TS_Port": "23",
                "TS_UPwd": SECRET_TELNET,
            },
        )
    )
    parts.append(
        make_tbl(
            "QDCfg",
            {
                "QdUUplugindEnable": str(uu),
                "OwdptsplugindEnable": str(owd),
                "YbbPlugindEnable": "0",
                "OwjdxbPlugindEnable": "0",
            },
        )
    )
    if plugin_rows:
        parts.append(make_tbl("DEV.PluginInfo", {}, rows=plugin_rows))
    parts.append(
        make_tbl(
            "WLAN",
            {
                "SSID": "fake-ssid",
                "PreSharedKey": SECRET_PSK,
                "MACAddress": SECRET_MAC,
            },
        )
    )
    parts.append(
        make_tbl(
            "DeviceInfo",
            {
                "SerialNumber": SECRET_SN,
                "MACAddress": SECRET_MAC,
            },
        )
    )
    parts.append("</DB>")
    return "\n".join(parts) + "\n"


class SecretAssertions(unittest.TestCase):
    def assert_no_secrets(self, text):
        for value in SECRET_VALUES:
            self.assertTrue(value not in text, "sensitive fixture value leaked")
        for field in SECRET_FIELD_NAMES:
            self.assertTrue(field not in text, "sensitive field name leaked")
        self.assertTrue("host_ed25519" not in text, "private key path leaked")
        self.assertTrue("authorized_keys" not in text, "authorized_keys path leaked")

    def assert_no_network_identifiers(self, text):
        self.assertIsNone(MAC_RE.search(text), "MAC address leaked")
        self.assertIsNone(
            re.search(r"(?:[0-9A-Fa-f]{1,4}:){4,}", text), "IPv6 address leaked"
        )
        self.assertTrue("<REDACTED-IPV6>" not in text)


class ParserTests(SecretAssertions):
    def test_parse_df(self):
        info = health_check.parse_df(BASE_DF)
        self.assertIsNotNone(info)
        self.assertEqual(info["used_kib"], 6304)
        self.assertEqual(info["available_kib"], 24416)

    def test_parse_df_wrapped_ubi_sr7410(self):
        wrapped = (
            "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
            "/dev/ubi0_0\n"
            "                        119716     16732    102984  14% /Plugin\n"
        )
        info = health_check.parse_df(wrapped)
        self.assertIsNotNone(info)
        self.assertEqual(info["filesystem"], "/dev/ubi0_0")
        self.assertEqual(info["total_kib"], 119716)
        self.assertEqual(info["used_kib"], 16732)
        self.assertEqual(info["available_kib"], 102984)
        self.assertEqual(info["mount"], "/Plugin")

    def test_parse_netstat(self):
        listeners = health_check.parse_netstat(BASE_NETSTAT)
        ports = {item["port"] for item in listeners}
        self.assertEqual(ports, {22, 23, 8085, 8086})
        address_22 = [
            item["address"] for item in listeners if item["port"] == 22
        ]
        self.assertIn("127.0.0.1", address_22)
        self.assertIn("192.168.5.1", address_22)

    def test_parse_iptables_and_drop(self):
        rules = health_check.parse_iptables(BASE_SRVDROP) + health_check.parse_iptables(
            BASE_SRVCNTRL
        )
        self.assertTrue(health_check.iptables_drops_port(rules, 23))
        self.assertTrue(health_check.iptables_drops_port(rules, 22))
        self.assertFalse(health_check.iptables_drops_port(rules, 8085))
        self.assertFalse(health_check.iptables_drops_port(rules, 8086))

    def test_parse_iptables_multiport(self):
        text = "-A srvcntrl -p tcp -m multiport --dports 8085,8086 -j DROP"
        rules = health_check.parse_iptables(text)
        self.assertTrue(health_check.iptables_drops_port(rules, 8085))
        self.assertTrue(health_check.iptables_drops_port(rules, 8086))

    def test_parse_ip_rule_and_reserved(self):
        rules = health_check.parse_ip_rule(BASE_IPRULE)
        self.assertTrue(len(rules) >= 7)
        self.assertEqual(health_check.reserved_conflicts(rules), [])
        conflict = health_check.parse_ip_rule(
            "100:\tfrom all fwmark 0x00100000 lookup 1000\n"
        )
        self.assertEqual(
            health_check.reserved_conflicts(conflict),
            ["pref 100", "table 1000", "fwmark 0x100000"],
        )

    def test_parse_meminfo_and_softirqs(self):
        meminfo = health_check.parse_meminfo(BASE_MEMINFO)
        self.assertEqual(meminfo["memavailable"], 257940)
        softirqs = health_check.parse_softirqs(BASE_SOFTIRQS)
        self.assertEqual(softirqs["CPU0"], 17845468)
        self.assertEqual(softirqs["CPU1"], 124889)

    def test_parse_bad_blocks_and_names(self):
        bad = health_check.parse_bad_blocks(BASE_SECTIONS["nand"])
        self.assertEqual(bad, {0: 0, 1: 0, 10: 0})
        names = health_check.parse_mtd_names(BASE_SECTIONS["nand_names"])
        self.assertEqual(names[10], "Plugin")

    def test_count_jffs2_crc_offsets_only_at(self):
        text = "\n".join(
            [
                "jffs2: notice: (110) check_node_data: wrong data CRC in data "
                "node at 0x01d21a90: read 0xf85fc5f8, calculated 0x6066fb3b.",
                "jffs2: notice: (110) check_node_data: wrong data CRC in data "
                "node at 0x001b51bc: read 0xe939d736, calculated 0xc01de8a2.",
                "jffs2: Node CRC error at 0x01d22000",
            ]
        )
        counts, offsets = health_check.count_jffs2_crc(text)
        self.assertEqual(counts, {"data": 2, "node": 1, "other": 0})
        self.assertEqual(
            offsets, ["0x01d21a90", "0x001b51bc", "0x01d22000"]
        )
        self.assertTrue("0xf85fc5f8" not in offsets)
        self.assertTrue("0x6066fb3b" not in offsets)

    def test_parse_verinfo_backup(self):
        soft, backup, states = health_check.parse_verinfo(BASE_VERINFO_4B8)
        self.assertEqual(soft, "V1.0.0.4B8.8000")
        self.assertEqual(backup, "V1.0.0.3B7.8000")
        self.assertTrue("curverIsBad" in states)

    def test_parse_lxc(self):
        lxc = health_check.parse_lxc(BASE_LXC_4B8)
        self.assertEqual(lxc["names"], ["nativeC"])
        self.assertEqual(lxc["info"]["name"], "nativeC")
        self.assertEqual(lxc["info"]["state"], "RUNNING")
        self.assertEqual(
            lxc["rootfs"],
            "lxc.rootfs.path = overlayfs:/lxc/lxclower:/apps/apps",
        )
        self.assert_no_network_identifiers(json.dumps(lxc))

    def test_lxc_info_parser_keeps_only_named_fields(self):
        lxc = health_check.parse_lxc(
            "nativeC\n---lxc-info\nName: nativeC\nState: RUNNING\nPID: 745\n"
            "---rootfs\nlxc.rootfs.path = overlayfs:/lxc/lxclower:/apps/apps\n"
        )
        self.assertEqual(
            sorted(lxc["info"]), ["name", "pid", "state"]
        )

    def test_find_dropbear_pids_prefers_pgrep(self):
        entries = health_check.parse_ps(BASE_PS_4B8)
        pids = health_check.find_dropbear_pids(entries, "1782\n")
        self.assertEqual(pids, [1782])
        self.assertNotIn(745, pids)
        self.assertNotIn(1, pids)

    def test_find_dropbear_pids_direct_and_loader_fallback(self):
        direct = health_check.parse_ps(
            " 922  router 2400 1396 S <0> dropbear -p 192.168.5.1:22 -s"
        )
        self.assertEqual(health_check.find_dropbear_pids(direct), [922])
        loader = health_check.parse_ps(BASE_PS_4B8)
        fallback = health_check.find_dropbear_pids(loader)
        self.assertEqual(fallback, [1782])

    def test_parse_iptables_marks_devwl(self):
        rules = health_check.parse_iptables(BASE_FWINPUT)
        self.assertTrue(
            any(
                rule["devwl"]
                and not rule["dports"]
                and rule["target"] == "DROP"
                for rule in rules
            )
        )

    def test_lxc_start_detected_without_args(self):
        entries = health_check.parse_ps(
            "  743  router 11176 2156 S <1> lxc-start"
        )
        self.assertTrue(health_check.lxc_start_running(entries))
        self.assertFalse(health_check.lxc_start_running([]))

    def test_parse_tables_ignores_sensitive_fields(self):
        xml = make_tbl(
            "CloudServer",
            {
                "AutoUpgrade": "0",
                "ScheduledUpgrade": "1",
                "TLSPW": SECRET_TLSPW,
            },
        )
        tables = health_check.parse_tables(
            xml, {"CloudServer": {"AutoUpgrade", "ScheduledUpgrade"}}
        )
        self.assertEqual(
            tables["CloudServer"][0],
            {"AutoUpgrade": "0", "ScheduledUpgrade": "1"},
        )
        self.assert_no_secrets(json.dumps(tables))

    def test_parse_tables_keeps_inline_dm_values_separate(self):
        xml = (
            '<Tbl name="CloudServer">\n<Row No="0">\n'
            f'<DM val="{SECRET_TLSPW}" name="TLSPW"/>'
            '<DM name="AutoUpgrade" val="0"/><DM val="1" name="ScheduledUpgrade"/>'
            '\n</Row>\n</Tbl>'
        )
        tables = health_check.parse_tables(
            xml, {"CloudServer": {"AutoUpgrade", "ScheduledUpgrade"}}
        )
        self.assert_no_secrets(json.dumps(tables))
        self.assertEqual(
            tables["CloudServer"], [{"AutoUpgrade": "0", "ScheduledUpgrade": "1"}]
        )

    def test_detect_generation(self):
        self.assertEqual(
            health_check.detect_generation("V1.0.0.3B7.8000", {"owdplugind": "1"}),
            "3B7-legacy-plugind",
        )
        self.assertEqual(
            health_check.detect_generation(
                "V1.0.0.4B8.8000", {"owdplugind": "0", "pluginmgr": "1"}
            ),
            "4B8-lxc-pluginmgr",
        )
        self.assertEqual(
            health_check.detect_generation("V1.0.0.3B7.8000", {}),
            "3B7-legacy-plugind",
        )


class LiveEvaluationTests(SecretAssertions):
    def test_simulated_3b7_report(self):
        checks = health_check.build_live_checks(make_sections(), BASE_DROPBEAR)
        by_id = checks_by_id(checks)
        self.assertEqual(by_id["firmware_ab_slots"]["status"], "PASS")
        self.assertEqual(by_id["autoupgrade_switches"]["status"], "WARN")
        self.assertEqual(by_id["nand_flash_health"]["status"], "PASS")
        self.assertEqual(by_id["persistence_autostart"]["status"], "WARN")
        self.assertEqual(by_id["security_exposure"]["status"], "WARN")
        self.assertEqual(by_id["runtime_resources_ffe"]["status"], "PASS")
        self.assertEqual(by_id["csp_routing_coexistence"]["status"], "PASS")
        self.assertEqual(by_id["offline_config_audit"]["status"], "INFO")
        self.assertEqual(by_id["readonly_guard"]["status"], "PASS")
        summary = health_check.summarize(checks)
        self.assertEqual(summary["overall"], "WARN")
        self.assertEqual(health_check.compute_exit_code(checks), 0)
        self.assertEqual(health_check.compute_exit_code(checks, strict=True), 1)
        report = {
            "tool": "health_check",
            "version": "1.0.0",
            "mode": "live",
            "generated_utc": "2026-01-01T00:00:00Z",
            "target": {"host": "192.168.5.1", "uid": 0},
            "summary": summary,
            "checks": checks,
        }
        self.assert_no_secrets(health_check.render_json(report))
        self.assert_no_secrets(health_check.render_text(report))

    def test_simulated_4b8_report(self):
        checks = health_check.build_live_checks(sections_4b8(), BASE_DROPBEAR)
        by_id = checks_by_id(checks)
        firmware = by_id["firmware_ab_slots"]
        self.assertEqual(firmware["status"], "PASS")
        self.assertTrue("4B8-lxc-pluginmgr" in firmware["summary"])
        self.assertTrue("backup V1.0.0.3B7.8000" in firmware["summary"])
        self.assertTrue(
            "othersoftVersion=V1.0.0.3B7.8000" in firmware["detail"]
        )
        self.assertTrue(
            "pluginmgr_path=/lxc/lxclower/bin/pluginmgr" in firmware["detail"]
        )
        self.assertTrue("pluginmgr_run=1" in firmware["detail"])
        self.assertTrue("lxcmgr_run=1" in firmware["detail"])

        persistence = by_id["persistence_autostart"]
        self.assertEqual(persistence["status"], "PASS")
        self.assertTrue("nativeC RUNNING" in persistence["summary"])
        self.assertTrue(
            "rootfs=lxc.rootfs.path = overlayfs:/lxc/lxclower:/apps/apps"
            in persistence["detail"]
        )
        self.assertTrue("lxc-start=1" in persistence["detail"])
        self.assertTrue("pluginmgr bin=1 path=/lxc/lxclower/bin/pluginmgr run=1" in persistence["detail"])
        self.assertTrue("LXCInfo name=nativeC enable=1 status=Up" in persistence["detail"])
        self.assertTrue("PluginInfo rows=2 enabled=2" in persistence["detail"])
        self.assertTrue(
            "dlspeedplugind bin=1 run=1 DLSPEEDPLUGIN.Enable=0 Status=0"
            in persistence["detail"]
        )
        self.assertTrue("hook_count=2 inert on 4B8" in persistence["detail"])
        self.assertTrue("not executed on 4B8" in persistence["recommendation"])

        security = by_id["security_exposure"]
        self.assertEqual(security["status"], "WARN")
        self.assertTrue("fwinput devwl default DROP=yes" in security["detail"])

        report = {
            "tool": "health_check",
            "version": "1.0.0",
            "mode": "live",
            "generated_utc": "2026-01-01T00:00:00Z",
            "target": {"host": "192.168.5.1", "uid": 0},
            "summary": health_check.summarize(checks),
            "checks": checks,
        }
        rendered = health_check.render_json(report) + health_check.render_text(report)
        self.assert_no_secrets(rendered)
        self.assert_no_network_identifiers(rendered)

    def test_4b8_native_stopped_warns(self):
        lxc = BASE_LXC_4B8.replace("State:          RUNNING", "State:          STOPPED")
        checks = health_check.build_live_checks(sections_4b8(lxc=lxc), BASE_DROPBEAR)
        persistence = checks_by_id(checks)["persistence_autostart"]
        self.assertEqual(persistence["status"], "WARN")
        self.assertTrue("nativeC=STOPPED" in persistence["summary"])

    def test_4b8_pluginmgr_not_running_warns(self):
        ps = BASE_PS_4B8.replace("  763  router 41556    4208  S    <0>  pluginmgr\n", "")
        checks = health_check.build_live_checks(sections_4b8(ps=ps), BASE_DROPBEAR)
        persistence = checks_by_id(checks)["persistence_autostart"]
        self.assertEqual(persistence["status"], "WARN")
        self.assertTrue("pluginmgr_run=0" in persistence["summary"])

    def test_4b8_rootfs_not_overlay_warns(self):
        lxc = BASE_LXC_4B8.replace(
            "overlayfs:/lxc/lxclower:/apps/apps", "/dev/mtdblock3"
        )
        checks = health_check.build_live_checks(sections_4b8(lxc=lxc), BASE_DROPBEAR)
        persistence = checks_by_id(checks)["persistence_autostart"]
        self.assertEqual(persistence["status"], "WARN")
        self.assertTrue("rootfs_ok=0" in persistence["summary"])

    def test_bad_block_and_auto_upgrade_and_8085_and_dropbear(self):
        netstat = "\n".join(
            [
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
                "tcp 0 0 0.0.0.0:8085 0.0.0.0:* LISTEN",
                "tcp 0 0 0.0.0.0:8086 0.0.0.0:* LISTEN",
                "tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN",
            ]
        )
        sections = make_sections(
            nand="/sys/class/mtd/mtd10/bad_blocks=3",
            cfg_cloudserver=make_tbl(
                "CloudServer",
                {
                    "AutoUpgrade": "1",
                    "ScheduledUpgrade": "1",
                    "StartTime": "020000",
                    "EndTime": "050000",
                },
            ),
            security=netstat,
        )
        bad_dropbear = {
            "922": "/lib/ld-linux.so.3 --library-path /kmodule/lib "
            "/Plugin/ssh32/dropbear -p 0.0.0.0:22 -P /var/run/dropbear.pid"
        }
        checks = health_check.build_live_checks(sections, bad_dropbear)
        by_id = checks_by_id(checks)
        self.assertEqual(by_id["nand_flash_health"]["status"], "FAIL")
        self.assertEqual(by_id["autoupgrade_switches"]["status"], "FAIL")
        self.assertEqual(by_id["security_exposure"]["status"], "FAIL")
        self.assertTrue(
            "unprotected" in by_id["security_exposure"]["summary"]
        )
        self.assertTrue(
            "wildcard" in by_id["security_exposure"]["detail"]
        )
        self.assertEqual(health_check.compute_exit_code(checks), 1)

    def test_8085_protected_reports_covered(self):
        srvdrop = BASE_SRVDROP + (
            "\n-A srvdrop -p tcp -m multiport --dports 8085,8086 -j DROP"
        )
        checks = health_check.build_live_checks(
            make_sections(srvdrop=srvdrop), BASE_DROPBEAR
        )
        security = checks_by_id(checks)["security_exposure"]
        self.assertTrue("8085/8086 ok" in security["summary"])
        self.assertTrue("covered=8085,8086" in security["detail"])

    def test_dropbear_without_s_fails(self):
        cmdlines = {
            "922": "/lib/ld-linux.so.3 --library-path /kmodule/lib "
            "/Plugin/ssh32/dropbear -p 192.168.5.1:22 -p 127.0.0.1:22 "
            "-P /var/run/dropbear.pid"
        }
        checks = health_check.build_live_checks(make_sections(), cmdlines)
        security = checks_by_id(checks)["security_exposure"]
        self.assertEqual(security["status"], "FAIL")
        self.assertTrue("without -s" in security["detail"])

    def test_clean_security_posture_passes(self):
        netstat = "\n".join(
            [
                "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
                "tcp 0 0 192.168.5.1:22 0.0.0.0:* LISTEN",
                "tcp 0 0 127.0.0.1:22 0.0.0.0:* LISTEN",
            ]
        )
        srvdrop = BASE_SRVDROP + (
            "\n-A srvdrop -p tcp -m multiport --dports 8085,8086 -j DROP"
        )
        checks = health_check.build_live_checks(
            make_sections(security=netstat, srvdrop=srvdrop), BASE_DROPBEAR
        )
        self.assertEqual(checks_by_id(checks)["security_exposure"]["status"], "PASS")

    def test_bad_back_slot_fails(self):
        verinfo = BASE_VERINFO.replace("backverIsBad: 0x00000000", "backverIsBad: 0x00000001")
        checks = health_check.build_live_checks(
            make_sections(verinfo=verinfo), BASE_DROPBEAR
        )
        self.assertEqual(checks_by_id(checks)["firmware_ab_slots"]["status"], "FAIL")

    def test_jffs2_crc_warns(self):
        checks = health_check.build_live_checks(
            make_sections(dmesg="jffs2: Data CRC error at 0x01d21a90"),
            BASE_DROPBEAR,
        )
        nand = checks_by_id(checks)["nand_flash_health"]
        self.assertEqual(nand["status"], "WARN")
        self.assertTrue("0x01d21a90" in nand["detail"])
        self.assertTrue(
            "JFFS2 read-time Data CRC notices: 1" in nand["summary"]
        )
        self.assertTrue("Data CRC notices=1" in nand["detail"])

    def test_jffs2_node_crc_uses_error_wording(self):
        checks = health_check.build_live_checks(
            make_sections(dmesg="jffs2: Node CRC error at 0x01d22000"),
            BASE_DROPBEAR,
        )
        nand = checks_by_id(checks)["nand_flash_health"]
        self.assertEqual(nand["status"], "WARN")
        self.assertTrue("JFFS2 CRC errors: 1" in nand["summary"])

    def test_fwinput_devwl_default_drop_semantics(self):
        security = checks_by_id(
            health_check.build_live_checks(
                make_sections(fwinput=BASE_FWINPUT), BASE_DROPBEAR
            )
        )["security_exposure"]
        self.assertEqual(security["status"], "WARN")
        self.assertTrue("fwinput devwl default DROP=yes" in security["detail"])
        self.assertTrue("LAN wildcard listeners" in security["detail"])

        accept_only = (
            "-N fwinput\n"
            "-A fwinput -m devwl -m state --state RELATED,ESTABLISHED -j ACCEPT\n"
        )
        security = checks_by_id(
            health_check.build_live_checks(
                make_sections(fwinput=accept_only), BASE_DROPBEAR
            )
        )["security_exposure"]
        self.assertTrue("fwinput devwl default DROP=no" in security["detail"])

    def test_plugin_space_thresholds(self):
        def section_with_free(free_kib):
            return make_sections(
                df_before="Filesystem 1024-blocks Used Available Use%% Mounted on\n"
                "/dev/mtdblock10 30720 20000 %d 60%% /Plugin" % free_kib,
                df_after="Filesystem 1024-blocks Used Available Use%% Mounted on\n"
                "/dev/mtdblock10 30720 20000 %d 60%% /Plugin" % free_kib,
            )

        self.assertEqual(
            checks_by_id(
                health_check.build_live_checks(
                    section_with_free(7000), BASE_DROPBEAR
                )
            )["nand_flash_health"]["status"],
            "FAIL",
        )
        self.assertEqual(
            checks_by_id(
                health_check.build_live_checks(
                    section_with_free(12000), BASE_DROPBEAR
                )
            )["nand_flash_health"]["status"],
            "WARN",
        )
        self.assertEqual(
            checks_by_id(
                health_check.build_live_checks(
                    section_with_free(24000), BASE_DROPBEAR
                )
            )["nand_flash_health"]["status"],
            "PASS",
        )

    def test_memory_thresholds(self):
        def runtime_with_available(available_kib):
            checks = health_check.build_live_checks(
                make_sections(runtime=make_meminfo(available_kib)), BASE_DROPBEAR
            )
            return checks_by_id(checks)["runtime_resources_ffe"]["status"]

        self.assertEqual(runtime_with_available(40000), "FAIL")
        self.assertEqual(runtime_with_available(90000), "WARN")
        self.assertEqual(runtime_with_available(200000), "PASS")

    def test_conntrack_thresholds(self):
        def runtime_with_conntrack(count):
            checks = health_check.build_live_checks(
                make_sections(conntrack="%d\n20000" % count), BASE_DROPBEAR
            )
            return checks_by_id(checks)["runtime_resources_ffe"]["status"]

        self.assertEqual(runtime_with_conntrack(17000), "FAIL")
        self.assertEqual(runtime_with_conntrack(13000), "WARN")
        self.assertEqual(runtime_with_conntrack(2000), "PASS")

    def test_ffe_overflow_warns(self):
        ffe = BASE_FFE.replace("overflow_cnt:0", "overflow_cnt:5")
        checks = health_check.build_live_checks(
            make_sections(ffe=ffe), BASE_DROPBEAR
        )
        runtime = checks_by_id(checks)["runtime_resources_ffe"]
        self.assertEqual(runtime["status"], "WARN")
        self.assertTrue("overflow_cnt=5" in runtime["summary"])

    def test_console_9099_owned_by_zteplus_is_pass(self):
        netstat = "\n".join([
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
            "tcp 0 0 192.168.5.1:22 0.0.0.0:* LISTEN",
            "tcp 0 0 0.0.0.0:8085 0.0.0.0:* LISTEN",
            "tcp 0 0 0.0.0.0:8086 0.0.0.0:* LISTEN",
            "tcp 0 0 0.0.0.0:9099 0.0.0.0:* LISTEN",
        ])
        ps = BASE_PS_4B8 + (
            " 2001  router 12345 4567 S <0> /Plugin/zteplus/bin/zteplus --config x\n")
        srvdrop = BASE_SRVDROP + (
            "\n-A srvdrop -p tcp -m multiport --dports 8085,8086 -j DROP")
        checks = health_check.build_live_checks(
            make_sections(security=netstat, ps=ps, srvdrop=srvdrop,
                          sec_zteplus="-A ZTEPLUS_SEC_GUARD -i lo -j RETURN"),
            BASE_DROPBEAR,
        )
        security = checks_by_id(checks)["security_exposure"]
        self.assertEqual(security["status"], "PASS")
        self.assertIn("9099 owned", security["summary"])

    def test_unowned_9099_listener_warns(self):
        netstat = "\n".join([
            "Proto Recv-Q Send-Q Local Address           Foreign Address         State",
            "tcp 0 0 192.168.5.1:22 0.0.0.0:* LISTEN",
            "tcp 0 0 0.0.0.0:9099 0.0.0.0:* LISTEN",
        ])
        checks = health_check.build_live_checks(
            make_sections(security=netstat), BASE_DROPBEAR)
        security = checks_by_id(checks)["security_exposure"]
        self.assertEqual(security["status"], "WARN")
        self.assertIn("9099 unprotected", security["summary"])

    def test_owned_tun_reservation_passes_while_zteplus_runs(self):
        conflict = BASE_IPRULE + "100:\tfrom all fwmark 0x100000 lookup 1000\n"
        ps = BASE_PS_4B8 + (
            " 2001  router 12345 4567 S <0> /Plugin/zteplus/bin/zteplus --config x\n")
        checks = health_check.build_live_checks(
            make_sections(iprule=conflict, ps=ps), BASE_DROPBEAR)
        csp = checks_by_id(checks)["csp_routing_coexistence"]
        self.assertEqual(csp["status"], "PASS")
        self.assertIn("owned by running zteplus", csp["summary"])

    def test_csp_conflict_warns(self):
        conflict = BASE_IPRULE + "100:\tfrom all fwmark 0x100000 lookup 1000\n"
        checks = health_check.build_live_checks(
            make_sections(iprule=conflict), BASE_DROPBEAR
        )
        csp = checks_by_id(checks)["csp_routing_coexistence"]
        self.assertEqual(csp["status"], "WARN")
        self.assertTrue("pref 100" in csp["summary"])

    def test_readonly_guard_detects_change(self):
        changed = BASE_DF.replace("6304", "6312", 1).replace("24416", "24408", 1)
        checks = health_check.build_live_checks(
            make_sections(df_after=changed), BASE_DROPBEAR
        )
        self.assertEqual(checks_by_id(checks)["readonly_guard"]["status"], "FAIL")

    def test_version_mismatch_warns(self):
        persistence = BASE_PERSISTENCE.replace("plugin_version=2.3.16", "plugin_version=2.3.15")
        checks = health_check.build_live_checks(
            make_sections(persistence=persistence), BASE_DROPBEAR
        )
        item = checks_by_id(checks)["persistence_autostart"]
        self.assertEqual(item["status"], "WARN")
        self.assertTrue("overwrite risk" in item["detail"])

    def test_hook_missing_fails_when_enabled(self):
        persistence = BASE_PERSISTENCE.replace("hook_count=2", "hook_count=0")
        checks = health_check.build_live_checks(
            make_sections(persistence=persistence), BASE_DROPBEAR
        )
        self.assertEqual(
            checks_by_id(checks)["persistence_autostart"]["status"], "FAIL"
        )


class OfflineAuditTests(SecretAssertions):
    def write_config(self, directory, name, content):
        path = os.path.join(directory, name)
        mode = "wb" if isinstance(content, bytes) else "w"
        kwargs = {} if isinstance(content, bytes) else {"encoding": "utf-8"}
        with open(path, mode, **kwargs) as handle:
            handle.write(content)
        return path

    def test_offline_xml_fail_and_redaction(self):
        xml = build_config_xml(auto=1, scheduled=1, timer=1, ts_enable=1)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.xml", xml)
            report = health_check.collect_offline_report(path)
            by_id = checks_by_id(report["checks"])
            self.assertEqual(report["mode"], "offline")
            self.assertEqual(by_id["autoupgrade_switches"]["status"], "FAIL")
            self.assertEqual(by_id["security_exposure"]["status"], "WARN")
            self.assertEqual(by_id["persistence_autostart"]["status"], "INFO")
            self.assertEqual(by_id["offline_config_audit"]["status"], "PASS")
            self.assertEqual(by_id["nand_flash_health"]["status"], "INFO")
            self.assertEqual(
                report["source"]["xml_bytes"], os.path.getsize(path)
            )
            self.assertEqual(health_check.compute_exit_code(report["checks"]), 1)
            rendered = health_check.render_text(report) + health_check.render_json(
                report
            )
            self.assert_no_secrets(rendered)
            self.assertTrue(directory not in rendered, "absolute path leaked")

    def test_offline_bin_decode_and_redaction(self):
        xml = build_config_xml(auto=0, scheduled=0, timer=0, ts_enable=0, uu=0)
        blob = zte_cfg.encode(
            xml.encode("utf-8"),
            "SR7110Key80718010",
            "SR7110Iv80718010",
            4096,
        )
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.bin", blob)
            report = health_check.collect_offline_report(path)
            by_id = checks_by_id(report["checks"])
            self.assertEqual(report["source"]["format"], "bin")
            self.assertEqual(
                report["source"]["xml_bytes"], len(xml.encode("utf-8"))
            )
            self.assertEqual(by_id["autoupgrade_switches"]["status"], "PASS")
            self.assertEqual(by_id["security_exposure"]["status"], "PASS")
            self.assertEqual(by_id["persistence_autostart"]["status"], "PASS")
            self.assertEqual(health_check.compute_exit_code(report["checks"]), 0)
            rendered = health_check.render_text(report) + health_check.render_json(
                report
            )
            self.assert_no_secrets(rendered)
            self.assertTrue(directory not in rendered, "absolute path leaked")

    def test_offline_main_exit_codes_and_strict(self):
        warn_xml = build_config_xml(
            auto=0, scheduled=1, timer=0, ts_enable=0, uu=0
        )
        clean_xml = build_config_xml(
            auto=0, scheduled=0, timer=0, ts_enable=0, uu=0
        )
        with tempfile.TemporaryDirectory() as directory:
            warn_path = self.write_config(directory, "warn.xml", warn_xml)
            clean_path = self.write_config(directory, "clean.xml", clean_xml)

            code, out, _err = run_main(["--offline-config", warn_path, "--json"])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["summary"]["overall"], "WARN")

            code, out, _err = run_main(
                ["--offline-config", warn_path, "--json", "--strict"]
            )
            self.assertEqual(code, 1)

            code, out, _err = run_main(["--offline-config", clean_path, "--json"])
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["summary"]["overall"], "PASS")
            self.assert_no_secrets(out)
            self.assertTrue(directory not in out, "absolute path leaked")

    def test_offline_missing_file_fails_sanitized(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "missing-config.bin")
            code, out, _err = run_main(["--offline-config", path, "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["checks"][0]["status"], "FAIL")
            self.assertTrue(directory not in out, "absolute path leaked")

    def test_offline_invalid_container_fails(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "bad.bin", b"not-a-config")
            code, out, _err = run_main(["--offline-config", path, "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertEqual(payload["checks"][0]["id"], "offline_config_audit")
            self.assertTrue("not-a-config" not in out)

    def test_offline_plugin_rows(self):
        rows = [
            {
                "Name": "dlspeed",
                "Version": "1.0",
                "Enable": "1",
                "Status": "Running",
                "StartCMD": SECRET_STARTCMD,
            }
        ]
        xml = build_config_xml(plugin_rows=rows)
        with tempfile.TemporaryDirectory() as directory:
            path = self.write_config(directory, "config.xml", xml)
            report = health_check.collect_offline_report(path)
            audit = checks_by_id(report["checks"])["offline_config_audit"]
            self.assertEqual(audit["status"], "PASS")
            self.assertTrue("audited_tables=6" in audit["detail"])
            self.assert_no_secrets(health_check.render_json(report))


class SafetyTests(SecretAssertions):
    def test_live_script_is_read_only(self):
        script = health_check.LIVE_SCRIPT
        forbidden_literals = (
            "sha256sum",
            "md5sum",
            "sysctl",
            "ethtool",
            "netstat -p",
            "reboot",
            "DB set",
            "DB save",
            "iptables -A",
            "iptables -I",
            "ip rule add",
            "ip route add",
            "authorized_keys",
            "host_ed25519",
            "/etc/shadow",
            "TS_UPwd",
            "TLSPW",
            "PreSharedKey",
            "StartCMD",
            "Password",
            "Username",
        )
        for literal in forbidden_literals:
            self.assertTrue(literal not in script, "forbidden command or field in live script")
        for word in ("head", "tail", "sort", "uniq"):
            self.assertIsNone(
                re.search(r"(?m)(?:^|[|;]\s*)%s\b" % word, script),
                "BusyBox-incompatible command in live script",
            )
        self.assertEqual(script.count("sendcmd 1 DB p "), 9)
        self.assertIn("netstat -lnt", script)
        self.assertIn("iptables -t filter -S srvdrop", script)
        self.assertIn("iptables -t filter -S srvcntrl", script)
        self.assertIn("iptables -t filter -S fwinput", script)
        self.assertIn("ip rule show", script)
        self.assertIn("df -k /Plugin", script)
        self.assertIn("/lxc/lxclower/bin/pluginmgr", script)
        self.assertIn("/kmodule/bin/pluginmgr", script)
        self.assertIn("othersoftVersion", script)
        self.assertIn("lxc-ls", script)
        self.assertIn("lxc-info -n nativeC", script)
        self.assertIn("grep -iE '^[[:space:]]*(Name|State|PID):'", script)
        self.assertIn("pgrep -f dropbear", script)

    def test_live_script_never_returns_container_ips(self):
        script = health_check.LIVE_SCRIPT
        info_line = (
            "lxc-info -n nativeC 2>/dev/null | "
            "grep -iE '^[[:space:]]*(Name|State|PID):'"
        )
        self.assertIn(info_line, script)
        self.assertNotIn("lxc-info -n nativeC 2>/dev/null\n", script)
        self.assertIn("sendcmd 1 DB p PluginInfo", script)
        self.assertIn(
            'name="(Name|Version|Enable|Status)"', script
        )
        self.assertNotIn('name="(Password|Username|StartCMD)"', script)

    def test_live_script_filters_cloudserver_before_output(self):
        script = health_check.LIVE_SCRIPT
        pattern = (
            r"sendcmd 1 DB p CloudServer[^\n]*\|\s*grep -E "
            r"'<Tbl\|<Row\|name=\"\(AutoUpgrade\|ScheduledUpgrade\|StartTime\|EndTime\)\"'"
        )
        self.assertIsNotNone(re.search(pattern, script))
        self.assertIn(
            'name="(TS_Enable|Lan_Enable|TS_Port)"', script
        )

    def test_script_has_no_absolute_local_paths(self):
        self.assertTrue("D:\\" not in health_check.LIVE_SCRIPT)
        self.assertTrue("C:\\" not in health_check.LIVE_SCRIPT)

    def test_error_report_is_sanitized(self):
        class Args:
            host = "192.168.5.1"
            offline_config = os.path.join("C:\\Users\\fake", "config.bin")

        check = health_check.make_check(
            "offline_config_audit",
            "config",
            "FAIL",
            "failed",
            "cannot read C:\\Users\\fake\\config.bin",
        )
        report = health_check._error_report("offline", Args(), check)
        rendered = health_check.render_json(report) + health_check.render_text(report)
        self.assertTrue("C:\\Users" not in rendered)
        self.assertTrue("config.bin" in rendered)


class ExitCodeTests(unittest.TestCase):
    def test_compute_exit_code(self):
        pass_check = health_check.make_check("x", "x", "PASS", "ok")
        warn_check = health_check.make_check("x", "x", "WARN", "warn")
        fail_check = health_check.make_check("x", "x", "FAIL", "fail")
        info_check = health_check.make_check("x", "x", "INFO", "info")
        self.assertEqual(health_check.compute_exit_code([pass_check]), 0)
        self.assertEqual(health_check.compute_exit_code([info_check]), 0)
        self.assertEqual(health_check.compute_exit_code([warn_check]), 0)
        self.assertEqual(health_check.compute_exit_code([warn_check], strict=True), 1)
        self.assertEqual(health_check.compute_exit_code([fail_check]), 1)
        self.assertEqual(
            health_check.compute_exit_code([pass_check, warn_check, fail_check]), 1
        )


def run_main(argv):
    out = StringIO()
    err = StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = health_check.main(argv)
    return code, out.getvalue(), err.getvalue()


if __name__ == "__main__":
    unittest.main()
