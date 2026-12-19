"""Offline tests for tools/zteplus_setup.py.

Every device interaction goes through `RouterTransport`, so the suite uses a
`FakeTransport` that emulates the BusyBox shell surface the installer relies on
(`df`, `cat`, `sendcmd 1 DB ...`, `test -e`, `sha256sum`, `ip rule`, bad blocks).
Nothing here touches a real router.
"""
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
import unittest.mock
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zteplus_setup  # noqa: E402
import zte_cfg  # noqa: E402

SAMPLE_XML = (
    b"<DB>\n"
    b'  <Tbl name="TelnetCfg" RowCount="1">\n'
    b'    <Row No="0">\n'
    b'      <DM name="TS_Enable" val="0"/>\n'
    b'      <DM name="Wan_Enable" val="0"/>\n'
    b'      <DM name="Lan_Enable" val="0"/>\n'
    b'      <DM name="TS_Port" val="23"/>\n'
    b'      <DM name="TS_UName" val="root"/>\n'
    b'      <DM name="TS_UPwd" val="stock"/>\n'
    b"    </Row>\n"
    b"  </Tbl>\n"
    b'  <Tbl name="CloudServer" RowCount="1">\n'
    b'    <Row No="0">\n'
    b'      <DM name="AutoUpgrade" val="1"/>\n'
    b'      <DM name="ScheduledUpgrade" val="1"/>\n'
    b"    </Row>\n"
    b"  </Tbl>\n"
    b"</DB>\n"
)

CHINA_RULES_FIXTURE = b"test mrs fixture"


def make_config_bin(xml=SAMPLE_XML):
    key_str, iv_str = zte_cfg.KEY_CANDIDATES[0]
    return zte_cfg.encode(xml, key_str, iv_str, 65536)


# ---------------------------------------------------------------------------
# Fake transport
# ---------------------------------------------------------------------------
class FakeTransport(zteplus_setup.RouterTransport):
    """In-memory router shell.

    Supported command shapes are intentionally narrow; anything unrecognised
    returns rc=127 so an accidental real-command dependency fails loudly.
    """

    def __init__(self, *, firmware="V1.0.0.4B8.8000", free_kib=22564, bad_blocks=0,
                 plugininfo=None, files=None, df_value=None, upgrade=None, get_data=None):
        self.firmware = firmware
        self.free_kib = free_kib
        self.bad_blocks = bad_blocks
        self.plugininfo = list(plugininfo or [])
        self.files = dict(files or {})
        self.get_data = dict(get_data or {})
        if zteplus_setup.CONFIG_PATH not in self.get_data:
            self.get_data[zteplus_setup.CONFIG_PATH] = json.dumps(
                {"auth": {"ha_token": "fake-ha-token"}}).encode("utf-8")
        self.commands = []
        self.uploads = []
        self.df_value = df_value
        self.upgrade = dict(upgrade or {"AutoUpgrade": "1", "ScheduledUpgrade": "1",
                                       "TimerSwitch": "0", "UpgradeUserCfgEn": "0"})
        self.status_ok = True
        self.closed = False

    # -- transport API ----------------------------------------------------
    def run(self, command, timeout=60):
        self.commands.append(command)
        cmd = command.strip()
        # Normalise the single-quoted paths the installer uses.
        unquoted = re.sub(r"'([^']*)'", r"\1", cmd)
        if cmd.startswith("df -k"):
            if self.df_value is not None:
                return 0, self.df_value, ""
            return 0, ("Filesystem           1K-blocks      Used Available Use%% Mounted on\n"
                       "/dev/mtdblock10          30720      8156     %d  21%% /Plugin\n"
                       % self.free_kib), ""
        if unquoted.startswith("cat /proc/zte/verinfo/softVersion"):
            return 0, self.firmware + "\n", ""
        if unquoted.startswith("cat /proc/zte/verinfo/othersoftVersion"):
            return 0, "", ""
        if "bad_blocks" in cmd:
            return 0, "%d\n" % self.bad_blocks, ""
        if cmd.startswith("ip rule show"):
            return 0, "0:\tfrom all lookup local\n32766:\tfrom all lookup main\n", ""
        if cmd.startswith("echo sec_guard="):
            return 0, ("sec_guard=0\nipv6=0\npkg=0\napp=0\nmount=0\ncgroup=0\n"), ""
        if ("wc -c <" in cmd):
            path = re.search(r"wc -c < '([^']+)'", cmd)
            data = self.get_data.get(path.group(1)) if path else None
            return (0, "%d\n" % len(data), "") if data is not None else (1, "", "No such file")
        if cmd.startswith("test -e"):
            match = re.search(r"test -e '([^']+)'", cmd)
            path = match.group(1) if match else ""
            exists = path in self.files or any(
                k.startswith(path.rstrip("/") + "/") for k in self.files)
            return 0, ("yes" if exists else "no") + "\n", ""
        if cmd.startswith("sendcmd 1 DB p PluginInfo"):
            if cmd.endswith("| grep -c 'ID' || true"):
                return 0, "%d\n" % len(self.plugininfo), ""
            return 0, self._render_plugininfo(), ""
        if cmd.startswith("sendcmd 1 DB p CloudServer") or cmd.startswith(
                "sendcmd 1 DB p TimeUpgrade") or cmd.startswith("sendcmd 1 DB p Upgrade"):
            if "grep -A0" in cmd:
                field = re.search(r'name="([^"]+)"', cmd)
                name = field.group(1) if field else ""
                value = self.upgrade.get(name, "")
                return 0, '<DM name="%s" val="%s"/>\n' % (name, value), ""
            return 0, self._render_upgrade(), ""
        if cmd.startswith("for t in CloudServer TimeUpgrade Upgrade"):
            return 0, self._render_upgrade(), ""
        if cmd.startswith("for f in /sys/class/mtd"):
            return 0, "%d\n" % self.bad_blocks, ""
        if cmd.startswith("sendcmd 1 DB addr PluginInfo"):
            self.plugininfo.append({})
            return 0, "", ""
        match = re.match(r"sendcmd 1 DB set PluginInfo (\d+) (\w+) (.*)$", cmd)
        if match:
            row, field, value = int(match.group(1)), match.group(2), match.group(3).strip('"')
            while len(self.plugininfo) <= row:
                self.plugininfo.append({})
            self.plugininfo[row]["row"] = row
            self.plugininfo[row][field] = value
            return 0, "", ""
        match = re.match(r"sendcmd 1 DB delr PluginInfo (\d+)", cmd)
        if match:
            row = int(match.group(1))
            self.plugininfo = [r for r in self.plugininfo if r.get("row") != row]
            return 0, "", ""
        if cmd.startswith("sendcmd 1 DB set ") and "TelnetCfg" in cmd:
            return 0, "", ""
        match = re.match(r"sendcmd 1 DB set (\w+) (\d+) (\w+) (\S+)$", cmd)
        if match:
            table, field, value = match.group(1), match.group(3), match.group(4)
            if table in ("CloudServer", "TimeUpgrade", "Upgrade"):
                self.upgrade[field] = value
                return 0, "", ""
        if cmd.startswith("sendcmd 1 DB save"):
            return 0, "", ""
        if cmd.startswith("mkdir -p") or cmd.startswith("chmod") or cmd.startswith(": >"):
            return 0, "", ""
        if "xzcat " in cmd:
            return 0, "", ""
        if re.match(r"^/var/run/zteplus/new-core (-V|-v|--version)", cmd):
            return 0, "Meow Meta 0.31.1\n", ""
        if re.match(r"^cp .*\.new$", cmd) or re.match(r"^mv .*\.new .*$", cmd) or cmd.startswith("printf "):
            return 0, "", ""
        if cmd.startswith("rm -f /var/run/zteplus/new-core"):
            return 0, "", ""
        if cmd.startswith("sha256sum") or "sha256sum" in cmd:
            path = re.search(r"sha256sum '([^']+)'", cmd)
            if path:
                digest = self.files.get(path.group(1))
                if digest is None:
                    return 1, "", "No such file"
                return 0, digest + "\n", ""
            return 1, "", "unparsed sha256sum"
        if "wget " in cmd or cmd.startswith("curl "):
            if self.status_ok:
                return 0, json.dumps({
                    "proxy_mode": "hybrid",
                    "safe_mode": False,
                    "core": {"driver": "meow-rs", "running": True,
                             "version": "0.31.1"},
                    "setup_required": True,
                }), ""
            return 1, "", "connection refused"
        if (cmd.startswith("for parent in ") or cmd.startswith("umount ")
                or cmd.startswith("for d in /sys") or " nohup /bin/sh " in cmd
                or cmd.startswith("nohup ") or cmd.startswith("cp ")
                or cmd.startswith("rm -f ") or "ip link del sidestore" in cmd
                or "ip rule del pref 100" in cmd or "killall telnetd" in cmd):
            return 0, "", ""
        if ("zteplus-watchdog-cleanup.sh" in cmd or "pkill" in cmd
                or cmd.startswith("rm -rf") or "stop.sh" in cmd):
            return 0, "", ""
        if cmd.startswith("/bin/sh") and "start.sh" in cmd:
            return 0, "dropbear: start requested\n", ""
        return 127, "", "unsupported fake command: " + cmd

    def _render_plugininfo(self):
        if not self.plugininfo:
            return ""
        out = ['<Tbl name="PluginInfo" RowCount="%d">' % len(self.plugininfo)]
        for i, row in enumerate(self.plugininfo):
            row = dict(row, row=i)
            out.append('<Row No="%d">' % i)
            for key in ("ViewName", "ID", "Name", "Version", "Enable", "Status",
                        "StartMode", "StartCMD", "StopCMD"):
                if key in row:
                    out.append('<DM name="%s" val="%s"/>' % (key, row[key]))
            out.append("</Row>")
        out.append("</Tbl>")
        return "\n".join(out) + "\n"

    def _render_upgrade(self):
        return "\n".join('<DM name="%s" val="%s"/>' % (k, v) for k, v in self.upgrade.items()) + "\n"

    def put(self, local_path, remote_path):
        self.uploads.append((local_path, remote_path))
        self.files[remote_path] = zteplus_setup.sha256_file(local_path)
        with open(local_path, "rb") as fh:
            self.get_data[remote_path] = fh.read()

    def get(self, remote_path):
        if remote_path not in self.get_data:
            raise zteplus_setup.SetupError("fake download missing: " + remote_path)
        return self.get_data[remote_path]

    def close(self):
        self.closed = True


# ---------------------------------------------------------------------------
# Firmware comparison
# ---------------------------------------------------------------------------
class FirmwareTests(unittest.TestCase):
    def test_ordering(self):
        cases = [
            ("V1.0.0.4B8.8000", "V1.0.0.4B8.8000", 0),
            ("V1.0.0.4B9.8000", "V1.0.0.4B8.8000", 1),
            ("V1.0.0.4B7.8000", "V1.0.0.4B8.8000", -1),
            ("V1.0.0.4A9.8000", "V1.0.0.4B8.8000", -1),
            ("V1.0.0.5A1.8000", "V1.0.0.4B8.8000", 1),
        ]
        for cur, minimum, want in cases:
            self.assertEqual(zteplus_setup.compare_firmware(cur, minimum), want, cur)

    def test_require_firmware(self):
        zteplus_setup.require_firmware("V1.0.0.4B8.8000")
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.require_firmware("V1.0.0.4B7.8000")

    def test_unparseable_strings_fall_back_to_lexical(self):
        self.assertEqual(zteplus_setup.compare_firmware("zzz", "aaa"), 1)
        self.assertEqual(zteplus_setup.compare_firmware("", ""), 0)


# ---------------------------------------------------------------------------
# Budget
# ---------------------------------------------------------------------------
class BudgetTests(unittest.TestCase):
    def test_meow_rs_default_fits(self):
        plan = zteplus_setup.budget_plan("meow-rs", 22 * zteplus_setup.MIB)
        self.assertTrue(plan["ok"])
        self.assertGreater(plan["free_after"], zteplus_setup.FLASH_FLOOR_BYTES)
        self.assertGreater(plan["free_after"], 8 * zteplus_setup.MIB)

    def test_mihomo_lite_tighter_but_fits(self):
        plan = zteplus_setup.budget_plan("mihomo-lite", 22 * zteplus_setup.MIB)
        self.assertTrue(plan["ok"])
        meow = zteplus_setup.budget_plan("meow-rs", 22 * zteplus_setup.MIB)
        # Reserve the full 2.5 MiB daemon envelope before the GC floor.
        self.assertAlmostEqual(plan["free_after"] / zteplus_setup.MIB, 7.62, places=1)
        self.assertAlmostEqual(meow["free_after"] / zteplus_setup.MIB, 10.94, places=1)
        self.assertLess(plan["free_after"], meow["free_after"])
        self.assertGreater(plan["free_after"] - zteplus_setup.FLASH_FLOOR_BYTES,
                           5 * zteplus_setup.MIB)

    def test_insufficient_space_flagged(self):
        plan = zteplus_setup.budget_plan("mihomo-lite", 10 * zteplus_setup.MIB)
        self.assertFalse(plan["ok"])

    def test_floor_is_respected(self):
        plan = zteplus_setup.budget_plan("meow-rs", 10 * zteplus_setup.MIB)
        self.assertEqual(plan["floor"], 2_621_440)
        self.assertFalse(plan["ok"])

    def test_unknown_core_rejected(self):
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.budget_plan("sing-box", 22 * zteplus_setup.MIB)

    def test_render_budget(self):
        text = zteplus_setup.render_budget(zteplus_setup.budget_plan("meow-rs", 22 * zteplus_setup.MIB))
        self.assertIn("verdict", text)
        self.assertIn("OK", text)


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------
class PreflightTests(unittest.TestCase):
    def test_healthy_device_is_ready(self):
        transport = FakeTransport()
        facts = zteplus_setup.collect_preflight(transport, core="meow-rs")
        self.assertTrue(facts["ok"], facts)
        names = {c["name"]: c["ok"] for c in facts["checks"]}
        self.assertTrue(names["firmware"])
        self.assertTrue(names["plugin space"])
        self.assertTrue(names["nand bad blocks"])

    def test_old_firmware_blocks(self):
        facts = zteplus_setup.collect_preflight(FakeTransport(firmware="V1.0.0.4B7.8000"))
        self.assertFalse(facts["ok"])
        failed = {c["name"] for c in facts["checks"] if not c["ok"]}
        self.assertIn("firmware", failed)

    def test_bad_blocks_block(self):
        facts = zteplus_setup.collect_preflight(FakeTransport(bad_blocks=2))
        self.assertFalse(facts["ok"])
        failed = {c["name"] for c in facts["checks"] if not c["ok"]}
        self.assertIn("nand bad blocks", failed)

    def test_low_space_blocks(self):
        facts = zteplus_setup.collect_preflight(FakeTransport(free_kib=4096))
        self.assertFalse(facts["ok"])
        failed = {c["name"] for c in facts["checks"] if not c["ok"]}
        self.assertIn("plugin space", failed)

    def test_open_upgrade_switch_is_a_warning_not_a_gate(self):
        transport = FakeTransport(upgrade={"AutoUpgrade": "1", "ScheduledUpgrade": "1",
                                           "TimerSwitch": "1", "UpgradeUserCfgEn": "0"})
        facts = zteplus_setup.collect_preflight(transport)
        ok = {c["name"]: c["ok"] for c in facts["checks"]}
        self.assertTrue(ok["silent upgrade switches"])
        self.assertTrue(any("silent-upgrade" in w for w in facts["warnings"]))
        self.assertTrue(facts["ok"])

    def test_closed_upgrade_switches_pass(self):
        transport = FakeTransport(upgrade={"AutoUpgrade": "0", "ScheduledUpgrade": "0",
                                           "TimerSwitch": "0", "UpgradeUserCfgEn": "0"})
        facts = zteplus_setup.collect_preflight(transport)
        ok = {c["name"]: c["ok"] for c in facts["checks"]}
        self.assertTrue(ok["silent upgrade switches"])

    def test_parse_errors_surface_as_failure(self):
        facts = zteplus_setup.collect_preflight(FakeTransport(df_value="garbage\n"))
        failed = {c["name"] for c in facts["checks"] if not c["ok"]}
        self.assertIn("plugin space", failed)

    def test_render_preflight(self):
        text = zteplus_setup.render_preflight(zteplus_setup.collect_preflight(FakeTransport()))
        self.assertIn("preflight:", text)
        self.assertIn("READY", text)


# ---------------------------------------------------------------------------
# gen-telnet-cfg
# ---------------------------------------------------------------------------
class TelnetCfgTests(unittest.TestCase):
    def test_enable_generates_password_and_roundtrips(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            out = os.path.join(tmp, "config-telnet.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin())
            result = zteplus_setup.gen_telnet_cfg(src, out)
            self.assertTrue(result["roundtrip_ok"])
            self.assertTrue(os.path.isfile(out))
            self.assertGreaterEqual(len(result["telnet_password"]), 16)
            # The rebuilt container decodes to XML with Telnet enabled.
            with open(out, "rb") as fh:
                blob = fh.read()
            key_str, iv_str = zte_cfg.discover_key(blob)
            xml, _chunk, _plain = zte_cfg.decode(blob, key_str, iv_str)
            text = xml.decode()
            self.assertIn('name="TS_Enable" val="1"', text)
            self.assertIn('name="Lan_Enable" val="1"', text)
            self.assertIn('name="Wan_Enable" val="0"', text)
            self.assertIn('name="TS_UPwd" val="%s"' % result["telnet_password"], text)

    def test_explicit_password_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            out = os.path.join(tmp, "out.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin())
            result = zteplus_setup.gen_telnet_cfg(src, out, password="SuperSecret123!")
            self.assertEqual(result["telnet_password"], "SuperSecret123!")

    def test_disable_mode_turns_telnet_off(self):
        xml = SAMPLE_XML.replace(b'name="TS_Enable" val="0"', b'name="TS_Enable" val="1"')
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            out = os.path.join(tmp, "off.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin(xml))
            result = zteplus_setup.gen_telnet_cfg(src, out, disable=True)
            self.assertIsNone(result["telnet_password"])
            with open(out, "rb") as fh:
                blob = fh.read()
            key_str, iv_str = zte_cfg.discover_key(blob)
            decoded, _chunk, _plain = zte_cfg.decode(blob, key_str, iv_str)
            self.assertIn(b'name="TS_Enable" val="0"', decoded)

    def test_missing_table_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            out = os.path.join(tmp, "out.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin(b"<DB>\n</DB>\n"))
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.gen_telnet_cfg(src, out)

    def test_corrupt_container_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            with open(src, "wb") as fh:
                fh.write(b"not a container")
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.gen_telnet_cfg(src, os.path.join(tmp, "out.bin"))

    def test_password_is_random_between_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin())
            a = zteplus_setup.gen_telnet_cfg(src, os.path.join(tmp, "a.bin"))
            b = zteplus_setup.gen_telnet_cfg(src, os.path.join(tmp, "b.bin"))
            self.assertNotEqual(a["telnet_password"], b["telnet_password"])

    def test_patches_port_control_telnet_serv_ip_mode(self):
        xml = (
            b"<DB>\n"
            b'  <Tbl name="TelnetCfg" RowCount="1"><Row No="0">'
            b'<DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/>'
            b'<DM name="Wan_Enable" val="0"/><DM name="TS_Port" val="23"/>'
            b'<DM name="TS_UName" val="root"/><DM name="TS_UPwd" val="old"/>'
            b"</Row></Tbl>\n"
            b'  <Tbl name="PortControl" RowCount="2">'
            b'<Row No="0"><DM name="ServName" val="HTTP"/><DM name="ServIPMode" val="3"/></Row>'
            b'<Row No="1"><DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/></Row>'
            b"</Tbl>\n</DB>\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "config.bin")
            out = os.path.join(tmp, "out.bin")
            with open(src, "wb") as fh:
                fh.write(make_config_bin(xml))
            zteplus_setup.gen_telnet_cfg(src, out)
            with open(out, "rb") as fh:
                blob = fh.read()
            k, iv = zte_cfg.discover_key(blob)
            dec, _, _ = zte_cfg.decode(blob, k, iv)
            self.assertIn(b'<DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="1"/>', dec)
            self.assertIn(b'<DM name="ServName" val="HTTP"/><DM name="ServIPMode" val="3"/>', dec)
            out2 = os.path.join(tmp, "off.bin")
            zteplus_setup.gen_telnet_cfg(out, out2, disable=True)
            with open(out2, "rb") as fh:
                blob2 = fh.read()
            dec2, _, _ = zte_cfg.decode(blob2, k, iv)
            self.assertIn(b'<DM name="ServName" val="TELNET"/><DM name="ServIPMode" val="0"/>', dec2)
            self.assertIn(b'<DM name="Lan_Enable" val="0"/>', dec2)


# ---------------------------------------------------------------------------
# SSH key generation
# ---------------------------------------------------------------------------
class SSHKeyTests(unittest.TestCase):
    def test_generates_unique_keypairs(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = zteplus_setup.generate_ssh_keypair(os.path.join(tmp, "a"))
            b = zteplus_setup.generate_ssh_keypair(os.path.join(tmp, "b"))
            self.assertNotEqual(a["public_key"], b["public_key"])
            self.assertTrue(a["public_key"].startswith("ssh-ed25519 "))
            self.assertTrue(os.path.isfile(a["private_key"]))
            self.assertTrue(os.path.isfile(a["public_key_path"]))

    def test_refuses_to_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k")
            zteplus_setup.generate_ssh_keypair(path)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.generate_ssh_keypair(path)

    def test_authorized_keys_line(self):
        line = zteplus_setup.authorized_keys_line("ssh-ed25519 AAAAC3Nza comment here")
        self.assertEqual(line, "ssh-ed25519 AAAAC3Nza")
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.authorized_keys_line("ssh-rsa AAAA")


# ---------------------------------------------------------------------------
# Config generation / validation
# ---------------------------------------------------------------------------
class ConfigTests(unittest.TestCase):
    def test_default_config_is_valid(self):
        config = zteplus_setup.build_config()
        zteplus_setup.validate_config(config)
        self.assertEqual(config["core"]["driver"], "meow-rs")
        self.assertEqual(config["core"]["china_ip_rules_path"], zteplus_setup.CHINA_IP_RULES_PATH)
        self.assertEqual(config["proxy"]["mode"], "hybrid")
        self.assertEqual(config["proxy"]["tun_stack"], "system")
        self.assertEqual(config["plugins"]["flash_floor_bytes"], 2_621_440)

    def test_ip_forward_is_not_in_config(self):
        """The hybrid default must never carry an ip_forward switch."""
        config = zteplus_setup.build_config()
        text = json.dumps(config)
        self.assertNotIn("ip_forward", text)

    def test_ha_token_and_api_secret_are_random(self):
        a = zteplus_setup.build_config()
        b = zteplus_setup.build_config()
        self.assertNotEqual(a["auth"]["ha_token"], b["auth"]["ha_token"])
        self.assertNotEqual(a["core"]["api_secret"], b["core"]["api_secret"])
        self.assertGreaterEqual(len(a["auth"]["ha_token"]), 24)

    def test_trusted_keys_enable_require_signature(self):
        config = zteplus_setup.build_config(trusted_keys=["AAA="])
        self.assertTrue(config["auth"]["require_signature"])
        self.assertEqual(config["auth"]["trusted_ed25519_keys"], ["AAA="])

    def test_mihomo_core_path(self):
        config = zteplus_setup.build_config(core="mihomo-lite")
        self.assertEqual(config["core"]["driver"], "mihomo-lite")
        self.assertTrue(config["core"]["xz_path"].endswith("/mihomo-lite.xz"))

    def test_invalid_mode_rejected(self):
        config = zteplus_setup.build_config()
        config["proxy"]["mode"] = "nft"
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)

    def test_gvisor_rejected(self):
        config = zteplus_setup.build_config()
        config["proxy"]["tun_stack"] = "gvisor"
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)

    def test_low_floor_rejected(self):
        config = zteplus_setup.build_config()
        config["plugins"]["flash_floor_bytes"] = 1024
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)

    def test_reserved_port_collision_rejected(self):
        config = zteplus_setup.build_config()
        config["proxy"]["mixed_port"] = 14554  # uuplugin
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)

    def test_config_json_roundtrip(self):
        config = zteplus_setup.build_config()
        blob = zteplus_setup.config_json(config)
        self.assertEqual(json.loads(blob.decode("utf-8")), config)
        self.assertTrue(blob.endswith(b"\n"))

    def test_sr7410_model_and_memory_override(self):
        config = zteplus_setup.build_config(
            model_name="BE7200 Pro+ / ZXSLC SR7410",
            memory_limit_mb=0,
        )
        zteplus_setup.validate_config(config)
        self.assertEqual(config["model_name"], "BE7200 Pro+ / ZXSLC SR7410")
        self.assertEqual(config["core"]["memory_limit_mb"], 0)


# ---------------------------------------------------------------------------
# PluginInfo rows
# ---------------------------------------------------------------------------
class PluginInfoTests(unittest.TestCase):
    def test_parse_rows(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "uu", "Enable": "1", "Status": "2"},
            {"row": 1, "ID": "wanchen", "Enable": "1", "Status": "2"},
        ])
        rows = zteplus_setup.plugininfo_rows(transport)
        self.assertEqual([r["ID"] for r in rows], ["uu", "wanchen"])

    def test_register_creates_a_new_row(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"},
                                              {"row": 1, "ID": "wanchen"}])
        result = zteplus_setup.register_plugininfo(transport, "zteplus")
        self.assertTrue(result["created"])
        self.assertEqual(result["row"], 2)
        self.assertEqual(zteplus_setup.find_plugininfo_row(transport, "zteplus")["ID"], "zteplus")
        # Stock rows are untouched.
        ids = [r["ID"] for r in zteplus_setup.plugininfo_rows(transport)]
        self.assertIn("uu", ids)
        self.assertIn("wanchen", ids)

    def test_register_is_idempotent(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "zteplus"}])
        result = zteplus_setup.register_plugininfo(transport, "zteplus")
        self.assertFalse(result["created"])
        self.assertEqual(result["row"], 0)

    def test_dry_run_register_writes_nothing(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"}])
        result = zteplus_setup.register_plugininfo(transport, "zteplus", dry_run=True)
        self.assertTrue(result["created"])
        # next_plugininfo_row only reads, so no write command may appear.
        self.assertFalse(any(c.startswith("sendcmd 1 DB set PluginInfo")
                             for c in transport.commands))
        self.assertIsNone(zteplus_setup.find_plugininfo_row(transport, "zteplus"))

    def test_remove_only_matching_row(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "uu"},
            {"row": 1, "ID": "zteplus",
             "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
        ])
        result = zteplus_setup.remove_plugininfo(transport, "zteplus")
        self.assertTrue(result["removed"])
        self.assertEqual([r["ID"] for r in zteplus_setup.plugininfo_rows(transport)], ["uu"])

    def test_startmode_and_commands(self):
        transport = FakeTransport(plugininfo=[])
        zteplus_setup.register_plugininfo(transport, "zteplus")
        row = zteplus_setup.find_plugininfo_row(transport, "zteplus")
        self.assertEqual(row["StartMode"], "1")
        self.assertEqual(row["Status"], "2")
        self.assertEqual(row["Enable"], "1")


# ---------------------------------------------------------------------------
# Install record + restore plan
# ---------------------------------------------------------------------------
class InstallRecordTests(unittest.TestCase):
    def _record(self):
        return zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="192.168.5.100",
            backup_dir="backups/20261213-120000-stock",
            created_paths=["/Plugin/zteplus", "/Plugin/apps/zteplus"],
            plugininfo_row=2,
            ssh_state={"installer_created_dir": True, "installer_created_row": True,
                       "plugininfo_row": 3, "pre_existing_dir": False,
                       "pre_existing_row": False},
            telnet_modified={"modified": True, "was_enabled": False},
            upgrade_switches_modified={"modified": True,
                                       "original": [["CloudServer", 0, "AutoUpgrade", "1"]]},
            trusted_keys=["AAA="],
        )

    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "install-record.json")
            record = self._record()
            zteplus_setup.write_install_record(path, record)
            loaded = zteplus_setup.load_install_record(path)
            self.assertEqual(loaded["plugininfo_row"], 2)
            self.assertEqual(loaded["core"], "meow-rs")
            self.assertEqual(loaded["ssh"]["plugininfo_row"], 3)
            self.assertFalse(loaded["telnet"]["was_enabled"])

    def test_standard_tier_preserves_ssh_and_settings(self):
        plan = zteplus_setup.plan_restore(self._record(), tier="standard")
        self.assertEqual(plan["tier"], "standard")
        self.assertIn("SSH (standard tier)", plan["preserve"])
        self.assertIn("Wi-Fi / WAN settings", plan["preserve"])
        self.assertIn("stock uu / wanchen rows", plan["preserve"])
        # Standard tier never touches the ssh32 dir or the upgrade switches.
        all_commands = " ".join(c for s in plan["steps"] for c in s.get("commands", []))
        self.assertNotIn("/Plugin/ssh32", all_commands)
        self.assertNotIn("AutoUpgrade", all_commands)

    def test_standard_tier_removes_plugininfo_and_dirs(self):
        plan = zteplus_setup.plan_restore(self._record(), tier="standard")
        actions = [s.get("action") for s in plan["steps"]]
        self.assertIn("delr-plugininfo", actions)
        stop_cmds = plan["steps"][0]["commands"]
        stop_joined = " ".join(stop_cmds)
        self.assertLess(stop_joined.index("stop.sh"), stop_joined.index("zteplus-watchdog-cleanup.sh"))
        self.assertIn("[i]nit", stop_joined)
        self.assertIn("[m]eow-rs", stop_joined)
        self.assertIn("[m]ihomo-lite", stop_joined)
        cleanup = " ".join(c for s in plan["steps"] for c in s.get("commands", []))
        self.assertIn("rm -rf /Plugin/zteplus /Plugin/apps/zteplus", cleanup)
        for token in (
            "ZTEPLUS_DNS_REDIR",
            "ZTEPLUS_TCP_REDIR",
            "ZTEPLUS_UDP_MARK",
            "ZTEPLUS_FWD_GUARD",
            "ZTEPLUS_SEC_GUARD",
            "ZTEPLUS_IPV6_ALLOW",
            "ZTEPLUS_PAUSED",
            "10.7.0.1/32",
            "ip link del sidestore",
            "ip rule del pref 100",
            "umount /var/run/zteplus",
            "/sys/fs/cgroup/memory/zteplus-*",
        ):
            self.assertIn(token, cleanup, token)

    def test_full_tier_closes_telnet_last(self):
        plan = zteplus_setup.plan_restore(self._record(), tier="full")
        self.assertTrue(plan["full_steps"])
        self.assertTrue(plan["full_steps"][-1].get("last"))
        self.assertIn("Telnet", plan["full_steps"][-1]["step"])
        telnet_cmds = " ".join(plan["full_steps"][-1]["commands"])
        self.assertIn("TelnetCfg 0 TS_Enable 0", telnet_cmds)
        self.assertIn("TelnetCfg 0 Wan_Enable 0", telnet_cmds)
        self.assertIn("TelnetCfg 0 Lan_Enable 0", telnet_cmds)
        self.assertIn("killall telnetd", telnet_cmds)

    def test_verify_restore_clean_checks_nat_mangle_filter_and_sidestore(self):
        transport = FakeTransport()
        res = zteplus_setup.verify_restore_clean(transport)
        self.assertTrue(res["ok"])
        cmd = transport.commands[-1]
        for token in ("iptables -t nat -S", "iptables -t mangle -S", "iptables -S", "ip6tables -S", "ZTEPLUS_", "10\\.7\\.0\\.1"):
            self.assertIn(token, cmd)

    def test_full_tier_removes_only_installer_created_ssh(self):
        record = self._record()
        record["ssh"]["installer_created_dir"] = False
        record["ssh"]["installer_created_row"] = False
        plan = zteplus_setup.plan_restore(record, tier="full")
        text = json.dumps(plan["full_steps"])
        self.assertNotIn("/Plugin/ssh32", text)

    def test_restore_config_bin_is_opt_in(self):
        without = zteplus_setup.plan_restore(self._record(), tier="full")
        self.assertNotIn("config.bin", json.dumps(without["full_steps"]))
        with_bin = zteplus_setup.plan_restore(self._record(), tier="full", restore_config_bin=True)
        self.assertIn("config.bin", json.dumps(with_bin["full_steps"]))

    def test_execute_standard_teardown(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "uu"},
            {"row": 1, "ID": "zteplus",
             "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
        ])
        record = self._record()
        plan = zteplus_setup.plan_restore(record, tier="standard")
        result = zteplus_setup.execute_restore(transport, record, plan)
        self.assertIn("stop service", result["executed"])
        self.assertIsNone(zteplus_setup.find_plugininfo_row(transport, "zteplus"))
        self.assertIsNotNone(zteplus_setup.find_plugininfo_row(transport, "uu"))

    def test_execute_dry_run_does_nothing(self):
        transport = FakeTransport(plugininfo=[{"row": 2, "ID": "zteplus"}])
        record = self._record()
        plan = zteplus_setup.plan_restore(record, tier="standard")
        before = list(transport.commands)
        result = zteplus_setup.execute_restore(transport, record, plan, dry_run=True)
        self.assertTrue(result["dry_run"])
        self.assertEqual(transport.commands, before)


# ---------------------------------------------------------------------------
# Core upgrade / rollback
# ---------------------------------------------------------------------------
class CoreUpgradeTests(unittest.TestCase):
    def _xz(self, tmp, size=1024):
        path = os.path.join(tmp, "core.xz")
        with open(path, "wb") as fh:
            fh.write(os.urandom(size))
        return path

    def test_meow_rs_uses_dual_staging(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._xz(tmp)
            plan = zteplus_setup.plan_core_upgrade(
                core="meow-rs", new_xz_path=path,
                history_dir=os.path.join(tmp, "hist"),
                free_bytes=22 * zteplus_setup.MIB,
            )
            self.assertEqual(plan["strategy"], "dual-tmpfs-staging")
            joined = " ".join(plan["commands"])
            self.assertIn("new-core", joined)
            # The old daemon is stopped and restarted detached, never blocked.
            self.assertIn("stop.sh", joined)
            self.assertIn(zteplus_setup.BUSYBOX + " nohup /bin/sh", joined)
            self.assertIn("rm -f '/var/run/zteplus/bin/meow-rs'", joined)

    def test_mihomo_uses_stop_then_stream(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._xz(tmp)
            plan = zteplus_setup.plan_core_upgrade(
                core="mihomo-lite", new_xz_path=path,
                history_dir=os.path.join(tmp, "hist"),
                free_bytes=22 * zteplus_setup.MIB,
            )
            self.assertEqual(plan["strategy"], "stop-then-stream")
            joined = " ".join(plan["commands"])
            self.assertIn("stop", joined)
            self.assertIn("start", joined)

    def test_low_space_blocks_upgrade(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._xz(tmp)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.plan_core_upgrade(
                    core="meow-rs", new_xz_path=path,
                    history_dir=os.path.join(tmp, "hist"),
                    free_bytes=1024,
                )

    def test_missing_package_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.plan_core_upgrade(
                    core="meow-rs", new_xz_path=os.path.join(tmp, "nope.xz"),
                    history_dir=os.path.join(tmp, "hist"),
                    free_bytes=22 * zteplus_setup.MIB,
                )

    def test_swap_commands_verify_sha256(self):
        commands = zteplus_setup.core_swap_commands("meow-rs", new_xz_sha256="ab" * 32)
        joined = " ".join(commands)
        self.assertIn("sha256sum", joined)
        self.assertIn("ab" * 32, joined)

    def test_swap_commands_read_the_uploaded_staging_path(self):
        """The staged path in the swap commands must match `staged_core_path`."""
        staged = zteplus_setup.staged_core_path("meow-rs")
        self.assertTrue(staged.endswith("/staging/meow-rs.xz"))
        joined = " ".join(zteplus_setup.core_swap_commands("meow-rs", new_xz_sha256="ab" * 32))
        self.assertIn(staged, joined)

    def test_upgrade_core_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core-bytes")
            transport = FakeTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"currently-installed-core",
            })
            args = zteplus_setup.build_parser().parse_args([
                "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            stream = io.StringIO()
            rc = zteplus_setup.cmd_upgrade_core(args, zteplus_setup.Console(stream),
                                             transport=transport)
            self.assertEqual(rc, 0)
            self.assertIn("status probe: OK", stream.getvalue())
            history = os.listdir(os.path.join(tmp, "backups", "core-history"))
            archives = [name for name in history if name.endswith(".xz")]
            self.assertEqual(len(archives), 1)
            self.assertTrue(archives[0].startswith("meow-rs-"))
            with open(os.path.join(tmp, "backups", "core-history", archives[0]), "rb") as fh:
                self.assertEqual(fh.read(), b"currently-installed-core")
            self.assertTrue(os.path.isfile(
                os.path.join(tmp, "backups", "core-history", archives[0] + ".sha256")))
            # The package was staged into tmpfs, not straight over the live file.
            staged = [r for _l, r in transport.uploads]
            self.assertIn(zteplus_setup.staged_core_path("meow-rs"), staged)

    def test_rollback_core_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            history = os.path.join(tmp, "backups", "core-history")
            os.makedirs(history)
            with open(os.path.join(history, "meow-rs-20260101-000000.xz"), "wb") as fh:
                fh.write(b"previous-core")
            transport = FakeTransport()
            args = zteplus_setup.build_parser().parse_args([
                "rollback-core", "--core", "meow-rs",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            rc = zteplus_setup.cmd_rollback_core(args, zteplus_setup.Console(io.StringIO()),
                                              transport=transport)
            self.assertEqual(rc, 0)

    def test_rollback_without_history_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport()
            args = zteplus_setup.build_parser().parse_args([
                "rollback-core", "--core", "meow-rs",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.cmd_rollback_core(args, zteplus_setup.Console(io.StringIO()),
                                             transport=transport)


# ---------------------------------------------------------------------------
# Status probe
# ---------------------------------------------------------------------------
class StatusProbeTests(unittest.TestCase):
    def test_ok(self):
        result = zteplus_setup.verify_status_endpoint(FakeTransport())
        self.assertTrue(result["ok"])
        self.assertEqual(result["driver"], "meow-rs")

    def test_failure(self):
        transport = FakeTransport()
        transport.status_ok = False
        result = zteplus_setup.verify_status_endpoint(transport)
        self.assertFalse(result["ok"])


# ---------------------------------------------------------------------------
# Uploads / panel handling
# ---------------------------------------------------------------------------
class UploadTests(unittest.TestCase):
    def test_expand_panel_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "assets"))
            with open(os.path.join(tmp, "index.html"), "w") as fh:
                fh.write("<html></html>")
            with open(os.path.join(tmp, "assets", "a.js"), "w") as fh:
                fh.write("x")
            pairs = zteplus_setup._expand_panel(tmp, "/Plugin/zteplus/panel")
            remotes = sorted(r for _l, r in pairs)
            self.assertIn("/Plugin/zteplus/panel/index.html", remotes)
            self.assertIn("/Plugin/zteplus/panel/assets/a.js", remotes)

    def test_expand_panel_zip(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "zashboard-3.30.0.zip")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("index.html", "<html></html>")
                zf.writestr("assets/a.js", "x")
            pairs = zteplus_setup._expand_panel(archive, "/p")
            remotes = sorted(r for _l, r in pairs)
            self.assertIn("/p/index.html", remotes)

    def test_expand_panel_zip_extracts_inside_workdir(self):
        import zipfile
        with tempfile.TemporaryDirectory() as tmp:
            archive = os.path.join(tmp, "zashboard-3.30.0.zip")
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("index.html", "<html></html>")
            workdir = os.path.join(tmp, "stage")
            os.makedirs(workdir)
            pairs = zteplus_setup._expand_panel(archive, "/p", workdir)
            self.assertTrue(os.path.isfile(os.path.join(workdir, "panel", "index.html")))
            self.assertEqual(sorted(r for _l, r in pairs), ["/p/index.html"])

    def test_expand_panel_rejects_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "panel.tar")
            with open(path, "w") as fh:
                fh.write("x")
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup._expand_panel(path, "/p")

    def test_verify_remote_sha256(self):
        transport = FakeTransport(files={"/Plugin/x": "ab" * 32})
        zteplus_setup._verify_remote_sha256(transport, "/Plugin/x", "ab" * 32)
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup._verify_remote_sha256(transport, "/Plugin/x", "cd" * 32)

    def test_app_wrappers_match_plugininfo_row(self):
        """The generated start/stop wrappers must match the registered StartCMD."""
        with tempfile.TemporaryDirectory() as tmp:
            app = zteplus_setup._stage_app_wrappers(tmp)
            with open(os.path.join(app, "control"), encoding="utf-8") as fh:
                control = fh.read()
            self.assertIn("StartCMD: /apps/apps/zteplus/start.sh", control)
            self.assertIn("StopCMD: /apps/apps/zteplus/stop.sh", control)
            self.assertIn("StartMode: 1", control)
            with open(os.path.join(app, "start.sh"), encoding="utf-8") as fh:
                start = fh.read()
            self.assertIn("exec /bin/sh \"$APP_DIR/init.sh\"", start)
            self.assertNotIn("\r", start)
            with open(os.path.join(app, "stop.sh"), encoding="utf-8") as fh:
                stop = fh.read()
            self.assertIn("zteplus-watchdog-cleanup.sh", stop)

    def test_plugininfo_startcmd_points_at_uploaded_wrapper(self):
        """`register_plugininfo` and `_stage_app_wrappers` must agree on paths."""
        commands = zteplus_setup.plugininfo_commands(
            "zteplus", 3,
            "/bin/sh /apps/apps/zteplus/start.sh",
            "/bin/sh /apps/apps/zteplus/stop.sh",
        )
        joined = " ".join(commands)
        self.assertIn("/apps/apps/zteplus/start.sh", joined)
        with tempfile.TemporaryDirectory() as tmp:
            app = zteplus_setup._stage_app_wrappers(tmp)
            with open(os.path.join(app, "control"), encoding="utf-8") as fh:
                control = fh.read()
            self.assertIn("/apps/apps/zteplus/start.sh", control)

    def test_collect_uploads_requires_artifacts(self):
        args = zteplus_setup.build_parser().parse_args(["install", "--dry-run"])
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup._collect_uploads(args, zteplus_setup.Console(io.StringIO()))

    def test_sha256_sidecars_match_init_sh_contract(self):
        """init.sh reads `$PKG/bin/*.xz.sha256`; the installer must upload them."""
        with tempfile.TemporaryDirectory() as tmp:
            daemon = os.path.join(tmp, "zteplus.xz")
            core = os.path.join(tmp, "meow-rs.xz")
            with open(daemon, "wb") as fh:
                fh.write(b"daemon-bytes")
            with open(core, "wb") as fh:
                fh.write(b"core-bytes")
            args = zteplus_setup.build_parser().parse_args([
                "install", "--dry-run", "--daemon", daemon, "--core-xz", core,
                "--skip-china-ip-rules"])
            staging = tempfile.mkdtemp()
            try:
                uploads = zteplus_setup._collect_uploads(
                    args, zteplus_setup.Console(io.StringIO()), staging)
                remotes = {remote: local for local, remote, _d in uploads}
                for remote in (zteplus_setup.BIN_DIR + "/zteplus.xz.sha256",
                               zteplus_setup.CORE_DIR + "/meow-rs.xz.sha256"):
                    self.assertIn(remote, remotes)
                    with open(remotes[remote], encoding="ascii") as fh:
                        line = fh.read().strip()
                    digest, name = line.split()
                    self.assertEqual(len(digest), 64)
                    self.assertTrue(remote.endswith("/" + name + ".sha256"))
            finally:
                zteplus_setup._cleanup_staging(staging)


class FullInstallTests(unittest.TestCase):
    """End-to-end install against the fake transport (no router)."""

    def setUp(self):
        self.rules_hash = unittest.mock.patch.object(
            zteplus_setup, "CHINA_IP_RULES_SHA256",
            zteplus_setup.sha256_bytes(CHINA_RULES_FIXTURE),
        )
        self.rules_hash.start()
        self.addCleanup(self.rules_hash.stop)

    def _args(self, tmp, *extra):
        daemon = os.path.join(tmp, "zteplus.xz")
        core = os.path.join(tmp, "meow-rs.xz")
        china_rules = os.path.join(tmp, "china-ip.mrs")
        with open(daemon, "wb") as fh:
            fh.write(b"fake-xz-daemon")
        with open(core, "wb") as fh:
            fh.write(b"fake-xz-core")
        with open(china_rules, "wb") as fh:
            fh.write(CHINA_RULES_FIXTURE)
        argv = ["install", "--host", "192.168.5.1", "--daemon", daemon,
                "--core-xz", core, "--skip-backup",
                "--backup-root", os.path.join(tmp, "backups"),
                "--china-ip-rules", china_rules]
        argv += list(extra)
        return zteplus_setup.build_parser().parse_args(argv)

    def test_full_install_writes_everything_and_a_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"},
                                                  {"row": 1, "ID": "wanchen"}])
            args = self._args(tmp, "--trusted-cpk-key", "AAA=")
            rc = zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                        transport=transport)
            self.assertEqual(rc, 0)
            required = [
                zteplus_setup.BIN_DIR + "/zteplus.xz",
                zteplus_setup.BIN_DIR + "/zteplus.xz.sha256",
                zteplus_setup.CORE_DIR + "/meow-rs.xz",
                zteplus_setup.CORE_DIR + "/meow-rs.xz.sha256",
                zteplus_setup.APP_DIR + "/init.sh",
                zteplus_setup.APP_DIR + "/zteplus-watchdog-cleanup.sh",
                zteplus_setup.APP_DIR + "/control",
                zteplus_setup.APP_DIR + "/start.sh",
                zteplus_setup.APP_DIR + "/stop.sh",
                zteplus_setup.CONFIG_PATH,
                zteplus_setup.CHINA_IP_RULES_PATH,
            ]
            for path in required:
                self.assertIn(path, transport.files, path)
            self.assertIn(zteplus_setup.RULES_DIR + "/ads.txt", transport.files)
            joined = "\n".join(transport.commands)
            self.assertIn("chmod 0755 " + zteplus_setup.APP_DIR + "/init.sh", joined)
            self.assertIn(zteplus_setup.BUSYBOX + " nohup /bin/sh " + zteplus_setup.APP_DIR + "/start.sh", joined)
            config = json.loads(transport.get_data[zteplus_setup.CONFIG_PATH].decode("utf-8"))
            self.assertTrue(config["auth"]["require_signature"])
            self.assertEqual(config["pcdn"]["ratio_threshold"], 0.8)

            # Stock rows untouched; exactly one new row appended.
            rows = zteplus_setup.plugininfo_rows(transport)
            self.assertEqual([r["ID"] for r in rows], ["uu", "wanchen", "zteplus"])
            row = zteplus_setup.find_plugininfo_row(transport, "zteplus")
            self.assertEqual(row["StartMode"], "1")
            self.assertEqual(row["Status"], "2")
            self.assertEqual(row["Enable"], "1")

            # install-record.json exists and is loadable.
            record_dir = os.path.join(tmp, "backups")
            found = []
            for base, _dirs, names in os.walk(record_dir):
                if zteplus_setup.RECORD_NAME in names:
                    found.append(os.path.join(base, zteplus_setup.RECORD_NAME))
            self.assertEqual(len(found), 1, found)
            record = zteplus_setup.load_install_record(found[0])
            self.assertEqual(record["core"], "meow-rs")
            self.assertEqual(record["mode"], "hybrid")
            self.assertEqual(record["plugininfo_row"], 2)
            self.assertEqual(record["trusted_cpk_keys"], ["AAA="])
            self.assertIn(zteplus_setup.CONFIG_PATH, record["created_paths"])

    def test_install_is_idempotent_on_plugininfo(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport(plugininfo=[{"row": 0, "ID": "zteplus"}])
            args = self._args(tmp)
            zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                   transport=transport)
            rows = [r for r in zteplus_setup.plugininfo_rows(transport)
                    if r["ID"] == "zteplus"]
            self.assertEqual(len(rows), 1)

    def test_install_aborts_on_budget_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport(free_kib=1024)
            args = self._args(tmp)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                       transport=transport)
            self.assertEqual(transport.uploads, [])

    def test_install_aborts_when_artifact_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            transport = FakeTransport()
            argv = ["install", "--skip-backup",
                    "--backup-root", os.path.join(tmp, "backups")]
            args = zteplus_setup.build_parser().parse_args(argv)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                       transport=transport)
            self.assertEqual(transport.uploads, [])


# ---------------------------------------------------------------------------
# Dry-run flows
# ---------------------------------------------------------------------------
class DryRunTests(unittest.TestCase):
    def test_install_dry_run_performs_no_writes(self):
        transport = FakeTransport()
        args = zteplus_setup.build_parser().parse_args([
            "install", "--dry-run", "--host", "192.168.5.1", "--core", "meow-rs",
        ])
        stream = io.StringIO()
        console = zteplus_setup.Console(stream)
        rc = zteplus_setup.cmd_install(args, console, transport=transport)
        self.assertEqual(rc, 0)
        self.assertEqual(transport.uploads, [])
        output = stream.getvalue()
        self.assertIn("install plan:", output)
        self.assertIn("dry-run", output)

    def test_install_dry_run_reports_budget_failure(self):
        transport = FakeTransport(free_kib=1024)
        args = zteplus_setup.build_parser().parse_args(["install", "--dry-run"])
        console = zteplus_setup.Console(io.StringIO())
        rc = zteplus_setup.cmd_install(args, console, transport=transport)
        self.assertEqual(rc, 1)

    def test_restore_requires_record(self):
        args = zteplus_setup.build_parser().parse_args(
            ["restore-stock", "--record", "does-not-exist.json"])
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.cmd_restore_stock(args, zteplus_setup.Console(io.StringIO()))

    def test_restore_autodiscovers_latest_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "backups")
            older = os.path.join(root, "20260101-000000-stock")
            newer = os.path.join(root, "20261213-120000-stock")
            record = zteplus_setup.new_install_record(
                host="h", firmware="V1.0.0.4B8.8000", core="meow-rs", mode="hybrid",
                bind_addr="", backup_dir="b", created_paths=[], plugininfo_row=2,
                ssh_state={}, telnet_modified={}, upgrade_switches_modified={},
                trusted_keys=[],
            )
            for path in (older, newer):
                zteplus_setup.write_install_record(os.path.join(path, zteplus_setup.RECORD_NAME), record)
            os.utime(os.path.join(older, zteplus_setup.RECORD_NAME), (1, 1))
            os.utime(os.path.join(newer, zteplus_setup.RECORD_NAME), (2, 2))
            found = zteplus_setup.find_latest_install_record(root)
            self.assertTrue(found.startswith(newer), found)

            stream = io.StringIO()
            args = zteplus_setup.build_parser().parse_args(
                ["restore-stock", "--backup-root", root, "--dry-run"])
            rc = zteplus_setup.cmd_restore_stock(args, zteplus_setup.Console(stream))
            self.assertEqual(rc, 0)
            self.assertIn("using latest install record", stream.getvalue())

    def test_full_tier_requires_confirmation(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = zteplus_setup.new_install_record(
                host="h", firmware="V1.0.0.4B8.8000", core="meow-rs", mode="hybrid",
                bind_addr="", backup_dir="b", created_paths=[], plugininfo_row=2,
                ssh_state={}, telnet_modified={}, upgrade_switches_modified={},
                trusted_keys=[],
            )
            path = os.path.join(tmp, "r.json")
            zteplus_setup.write_install_record(path, record)
            args = zteplus_setup.build_parser().parse_args(
                ["restore-stock", "--record", path, "--tier", "full"])
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.cmd_restore_stock(args, zteplus_setup.Console(io.StringIO()))

    def test_restore_dry_run_prints_plan(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = zteplus_setup.new_install_record(
                host="h", firmware="V1.0.0.4B8.8000", core="meow-rs", mode="hybrid",
                bind_addr="", backup_dir="b", created_paths=[], plugininfo_row=2,
                ssh_state={}, telnet_modified={}, upgrade_switches_modified={},
                trusted_keys=[],
            )
            path = os.path.join(tmp, "r.json")
            zteplus_setup.write_install_record(path, record)
            stream = io.StringIO()
            args = zteplus_setup.build_parser().parse_args(
                ["restore-stock", "--record", path, "--dry-run"])
            rc = zteplus_setup.cmd_restore_stock(args, zteplus_setup.Console(stream))
            self.assertEqual(rc, 0)
            self.assertIn("dry-run", stream.getvalue())


# ---------------------------------------------------------------------------
# bootstrap-ssh (fully offline with the fake transport)
# ---------------------------------------------------------------------------
class _SyntheticSSH32RootMixin:
    """Provide a temporary ROOT containing a synthetic deploy/ssh32 tree.

    `deploy/` is gitignored and absent on clean checkouts (such as GitHub
    Actions CI); bootstrap-ssh tests must not depend on local developer
    binaries.
    """

    def setUp(self):
        super().setUp()
        self._ssh32_tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._ssh32_tmp.cleanup)
        ssh32_dir = os.path.join(self._ssh32_tmp.name, "deploy", "ssh32")
        os.makedirs(ssh32_dir, exist_ok=True)
        for name, content in (
            ("dropbear", b"\x7fELF-synthetic-dropbear\n"),
            ("libc.so.6", b"synthetic-libc\n"),
            ("ld-linux.so.3", b"synthetic-ld\n"),
            (
                "start.sh",
                b'#!/bin/sh\nBASE=/Plugin/ssh32\necho "dropbear: start requested"\n',
            ),
            (
                "stop.sh",
                b'#!/bin/sh\nBASE=/Plugin/ssh32\necho "dropbear stopped"\n',
            ),
        ):
            with open(os.path.join(ssh32_dir, name), "wb") as fh:
                fh.write(content)
        self._root_patch = unittest.mock.patch.object(
            zteplus_setup, "ROOT", self._ssh32_tmp.name
        )
        self._root_patch.start()
        self.addCleanup(self._root_patch.stop)


class BootstrapTests(_SyntheticSSH32RootMixin, unittest.TestCase):
    def test_bootstrap_deploys_independent_ssh_and_closes_telnet(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"},
                                              {"row": 1, "ID": "wanchen"}])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--host", "192.168.5.1",
                "--key-out", os.path.join(tmp, "id_ed25519"),
                "--record", os.path.join(tmp, "bootstrap.json"),
                "--allow-unverified",
            ])
            console = zteplus_setup.Console(io.StringIO())
            # Stub the live probe so the test never opens a socket.
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": True, "detail": "uid 0"}
            try:
                rc = zteplus_setup.cmd_bootstrap_ssh(args, console, transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            self.assertEqual(rc, 0)
            # A brand-new keypair exists and no shared key was used.
            self.assertTrue(os.path.isfile(os.path.join(tmp, "id_ed25519")))
            # ssh32 got its own PluginInfo row; stock rows are untouched.
            row = zteplus_setup.find_plugininfo_row(transport, "ssh32")
            self.assertIsNotNone(row)
            self.assertEqual([r["ID"] for r in zteplus_setup.plugininfo_rows(transport)],
                             ["uu", "wanchen", "ssh32"])
            # Plaintext Telnet was disabled by default.
            joined = " ".join(transport.commands)
            self.assertIn("sendcmd 1 DB set TelnetCfg 0 TS_Enable 0", joined)
            with open(os.path.join(tmp, "bootstrap.json"), encoding="utf-8") as fh:
                record = json.load(fh)
            self.assertTrue(record["telnet"]["modified"])

    def test_bootstrap_keep_telnet_opt_in(self):
        transport = FakeTransport(plugininfo=[])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
                "--keep-telnet", "--allow-unverified",
            ])
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": True, "detail": "uid 0"}
            try:
                rc = zteplus_setup.cmd_bootstrap_ssh(args, zteplus_setup.Console(io.StringIO()),
                                                  transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            self.assertEqual(rc, 0)
            joined = " ".join(transport.commands)
            self.assertNotIn("TS_Enable 0", joined)

    def test_bootstrap_does_not_duplicate_existing_row(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "ssh32"}])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
                "--allow-unverified",
            ])
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": True, "detail": "uid 0"}
            try:
                zteplus_setup.cmd_bootstrap_ssh(args, zteplus_setup.Console(io.StringIO()),
                                             transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            rows = [r for r in zteplus_setup.plugininfo_rows(transport) if r["ID"] == "ssh32"]
            self.assertEqual(len(rows), 1)

    def test_bootstrap_refuses_when_dropbear_tree_is_missing(self):
        """deploy/ is gitignored; a missing tree must fail, not deploy junk."""
        with tempfile.TemporaryDirectory() as tmp:
            # ROOT with no deploy/ssh32
            with unittest.mock.patch.object(zteplus_setup, "ROOT", tmp):
                with self.assertRaises(zteplus_setup.SetupError) as ctx:
                    zteplus_setup._stage_ssh32(tmp, "ssh-ed25519 AAAAC3Nza")
                self.assertIn("dropbear", str(ctx.exception))

    def test_staged_ssh32_contains_only_the_user_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            runtime, app = zteplus_setup._stage_ssh32(
                tmp, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample")
            keys = os.path.join(runtime, "dbd", "authorized_keys")
            with open(keys, encoding="utf-8") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
            self.assertEqual(len(lines), 1)
            self.assertTrue(lines[0].startswith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample"))
            # Runtime keeps the real deploy scripts; the app wrappers exec them.
            with open(os.path.join(runtime, "start.sh"), encoding="utf-8") as fh:
                runtime_start = fh.read()
            self.assertIn("BASE=/Plugin/ssh32", runtime_start)
            self.assertNotIn("/Plugin/apps/ssh32", runtime_start)
            with open(os.path.join(app, "start.sh"), encoding="utf-8") as fh:
                app_start = fh.read()
            self.assertIn("exec /bin/sh /Plugin/ssh32/start.sh", app_start)
            self.assertNotIn("/Plugin/apps/ssh32/start.sh", app_start)
            # The generated wrappers are LF-only (BusyBox sh rejects CR).
            for name in ("control", "start.sh", "stop.sh"):
                with open(os.path.join(app, name), "rb") as fh:
                    self.assertNotIn(b"\r", fh.read(), name)
            self.assertTrue(os.path.isfile(os.path.join(runtime, "dbd", "authorized_keys")))

    def test_bootstrap_lock_upgrade_records_originals(self):
        transport = FakeTransport(plugininfo=[])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
                "--lock-upgrade", "--allow-unverified",
                "--record", os.path.join(tmp, "rec.json"),
            ])
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": True, "detail": "uid 0"}
            try:
                zteplus_setup.cmd_bootstrap_ssh(args, zteplus_setup.Console(io.StringIO()),
                                             transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            with open(os.path.join(tmp, "rec.json"), encoding="utf-8") as fh:
                record = json.load(fh)
            self.assertTrue(record["upgrade_switches"]["modified"])
            self.assertEqual(transport.upgrade["AutoUpgrade"], "0")
            self.assertEqual(transport.upgrade["ScheduledUpgrade"], "0")


# ---------------------------------------------------------------------------
# Transport helpers
# ---------------------------------------------------------------------------
class TransportHelperTests(unittest.TestCase):
    def test_shell_quote(self):
        self.assertEqual(zteplus_setup.shell_quote("a b"), "'a b'")
        self.assertEqual(zteplus_setup.shell_quote("it's"), "'it'\\''s'")

    def test_must_raises_on_failure(self):
        transport = FakeTransport()
        with self.assertRaises(zteplus_setup.SetupError):
            transport.must("definitely-not-a-command")

    def test_df_bytes(self):
        transport = FakeTransport(free_kib=22564)
        self.assertEqual(transport.df_bytes("/Plugin"), 22564 * 1024)

    def test_df_bytes_wrapped_ubi_sr7410(self):
        wrapped = (
            "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
            "/dev/ubi0_0\n"
            "                        119716     16732    102984  14% /Plugin\n"
        )
        transport = FakeTransport(df_value=wrapped)
        self.assertEqual(transport.df_bytes("/Plugin"), 102984 * 1024)

    def test_df_bytes_bad_output(self):
        transport = FakeTransport(df_value="garbage\n")
        with self.assertRaises(zteplus_setup.SetupError):
            transport.df_bytes("/Plugin")


# ---------------------------------------------------------------------------
# Audit rework (Part B) regression tests
# ---------------------------------------------------------------------------
class BuildConfigDefaultsTests(unittest.TestCase):
    def test_pcdn_and_notifications_match_go_defaults(self):
        config = zteplus_setup.build_config()
        self.assertEqual(config["pcdn"], {
            "enabled": False, "ratio_threshold": 0.80,
            "min_upload_mib": 512, "window_minutes": 60,
        })
        self.assertEqual(config["plugins"]["memory_cap_mb"], 32)
        self.assertEqual(config["notifications"]["cooldown_minutes"], 10)
        self.assertEqual(config["notifications"]["preferences"], {
            "pcdn_ratio": True, "safe_mode": True,
            "core_crash": True, "plugin_low_space": True,
        })

    def test_version_strings_are_1_0_0(self):
        cmds = zteplus_setup.plugininfo_commands("zteplus", 1, "/a", "/b")
        self.assertIn("sendcmd 1 DB set PluginInfo 1 Version 1.0.0", cmds)
        rec = zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
            plugininfo_row=1, ssh_state={}, telnet_modified={},
            upgrade_switches_modified={}, trusted_keys=[],
        )
        self.assertEqual(rec["version"], "1.0.0")
        with tempfile.TemporaryDirectory() as tmp:
            app = zteplus_setup._stage_app_wrappers(tmp)
            with open(os.path.join(app, "control"), encoding="utf-8") as fh:
                self.assertIn("Version: 1.0.0\n", fh.read())

    def test_require_signature_is_secure_by_default(self):
        self.assertTrue(zteplus_setup.build_config()["auth"]["require_signature"])
        dev = zteplus_setup.build_config(allow_unsigned=True)
        self.assertFalse(dev["auth"]["require_signature"])

    def test_pcdn_validation(self):
        config = zteplus_setup.build_config()
        config["pcdn"]["ratio_threshold"] = 0
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)
        config = zteplus_setup.build_config()
        config["pcdn"]["window_minutes"] = 5000
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.validate_config(config)


class SafeTransportTests(unittest.TestCase):
    def test_ssh_put_streams_over_stdin_and_creates_parents(self):
        with tempfile.TemporaryDirectory() as tmp:
            local = os.path.join(tmp, "asset.bin")
            with open(local, "wb") as fh:
                fh.write(b"payload-bytes")
            transport = zteplus_setup.SSHTransport("192.168.5.1", "root", "k")
            with unittest.mock.patch.object(
                    zteplus_setup.subprocess, "run") as run:
                run.return_value = unittest.mock.Mock(returncode=0, stdout=b"", stderr=b"")
                transport.put(local, "/Plugin/zteplus/panel/assets/a.js")
                args, kwargs = run.call_args
                command = args[0][-1]
                self.assertIn("mkdir -p '/Plugin/zteplus/panel/assets'", command)
                self.assertIn("cat > '/Plugin/zteplus/panel/assets/a.js.tmp'", command)
                self.assertEqual(kwargs["input"], b"payload-bytes")
                self.assertNotIn("scp", args[0])

    def test_ssh_get_returns_raw_bytes(self):
        transport = zteplus_setup.SSHTransport("192.168.5.1", "root", "k")
        with unittest.mock.patch.object(
                zteplus_setup.subprocess, "run") as run:
            run.return_value = unittest.mock.Mock(returncode=0, stdout=b"\x00xz", stderr=b"")
            self.assertEqual(transport.get("/Plugin/zteplus/core/meow-rs.xz"), b"\x00xz")

    def test_remote_sha256_uses_busybox_only(self):
        transport = FakeTransport(files={"/Plugin/x": "ab" * 32})
        zteplus_setup._verify_remote_sha256(transport, "/Plugin/x", "ab" * 32)
        command = transport.commands[-1]
        self.assertIn(zteplus_setup.BUSYBOX + " sha256sum", command)
        self.assertIn(zteplus_setup.BUSYBOX + " awk", command)
        self.assertNotIn("|| sha256sum", command)


class BackupFlowTests(unittest.TestCase):
    def _install_args(self, tmp, *extra):
        daemon = os.path.join(tmp, "zteplus.xz")
        core = os.path.join(tmp, "meow-rs.xz")
        with open(daemon, "wb") as fh:
            fh.write(b"fake-xz-daemon")
        with open(core, "wb") as fh:
            fh.write(b"fake-xz-core")
        return zteplus_setup.build_parser().parse_args([
            "install", "--host", "192.168.5.1", "--daemon", daemon,
            "--core-xz", core, "--backup-root", os.path.join(tmp, "backups"),
            "--web-password", "Sup3rSecret!", "--ssh-user", "opsuser",
            "--ssh-port", "2222", "--bind-addr", "192.168.5.100",
            "--ssh-key", "keys/custom", "--skip-china-ip-rules",
        ] + list(extra))

    def test_install_does_not_precreate_backup_dir_and_never_puts_password_on_argv(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = self._install_args(tmp)
            transport = FakeTransport()
            calls = []
            seen = {}

            def fake_run(cmd, **kwargs):
                calls.append((list(cmd), dict(kwargs)))
                if "--label" in cmd:
                    out = cmd[cmd.index("--out") + 1]
                    label = cmd[cmd.index("--label") + 1]
                    dest = os.path.join(out, label)
                    seen["dest"] = dest
                    seen["existed_at_backup"] = os.path.exists(dest)
                    os.makedirs(dest)
                    return unittest.mock.Mock(returncode=0, stdout="", stderr="")
                return unittest.mock.Mock(returncode=0, stdout="0 checks, 0 failed\n", stderr="")

            with unittest.mock.patch.object(zteplus_setup.subprocess, "run", side_effect=fake_run):
                rc = zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                            transport=transport)
            self.assertEqual(rc, 0)
            self.assertFalse(seen["existed_at_backup"],
                             "backup.py must receive a non-existent destination")
            backup_cmd, backup_kwargs = calls[0]
            self.assertNotIn("--password", backup_cmd)
            self.assertNotIn("Sup3rSecret!", " ".join(backup_cmd))
            self.assertEqual(backup_kwargs["env"]["ROUTER_PW"], "Sup3rSecret!")
            for cmd, _kwargs in calls:
                self.assertIn("--ssh-user", cmd)
                self.assertIn("opsuser", cmd)
                self.assertIn("--ssh-port", cmd)
                self.assertIn("2222", cmd)
                self.assertIn("--bind-addr", cmd)
                self.assertIn("--ssh-key", cmd)

    def test_install_record_marks_plugininfo_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = self._install_args(tmp, "--skip-backup")
            transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"}])
            zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                   transport=transport)
            record = zteplus_setup.load_install_record(
                zteplus_setup.find_latest_install_record(os.path.join(tmp, "backups")))
            self.assertTrue(record["plugininfo_created"])
            self.assertEqual(record["plugininfo_id"], "zteplus")
            self.assertEqual(record["plugininfo_row"], 1)

    def test_install_merges_bootstrap_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            bootstrap = zteplus_setup.new_install_record(
                host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
                mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
                plugininfo_row=1, plugininfo_id="ssh32",
                ssh_state={"installer_created_dir": True, "installer_created_row": True,
                           "plugininfo_row": 1},
                telnet_modified={"modified": True, "was_enabled": False},
                upgrade_switches_modified={
                    "modified": True,
                    "original": [["CloudServer", 0, "AutoUpgrade", "1"]]},
                trusted_keys=[],
            )
            boot_path = os.path.join(tmp, "bootstrap.json")
            zteplus_setup.write_install_record(boot_path, bootstrap)
            args = self._install_args(tmp, "--skip-backup",
                                      "--bootstrap-record", boot_path)
            transport = FakeTransport()
            zteplus_setup.cmd_install(args, zteplus_setup.Console(io.StringIO()),
                                   transport=transport)
            record = zteplus_setup.load_install_record(
                zteplus_setup.find_latest_install_record(os.path.join(tmp, "backups")))
            self.assertTrue(record["ssh"]["installer_created_dir"])
            self.assertFalse(record["telnet"]["was_enabled"])
            self.assertTrue(record["upgrade_switches"]["modified"])


class BootstrapSafetyTests(_SyntheticSSH32RootMixin, unittest.TestCase):
    def test_nested_authorized_keys_is_uploaded(self):
        transport = FakeTransport(plugininfo=[])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
                "--allow-unverified",
            ])
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": True, "detail": "uid 0"}
            try:
                zteplus_setup.cmd_bootstrap_ssh(args, zteplus_setup.Console(io.StringIO()),
                                             transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            remotes = [remote for _local, remote in transport.uploads]
            self.assertIn("/Plugin/ssh32/dbd/authorized_keys", remotes)
            self.assertIn("/Plugin/ssh32/dropbear", remotes)
            self.assertIn("/Plugin/apps/ssh32/start.sh", remotes)
            runtime_start = transport.get_data["/Plugin/ssh32/start.sh"].decode()
            app_start = transport.get_data["/Plugin/apps/ssh32/start.sh"].decode()
            self.assertIn("BASE=/Plugin/ssh32", runtime_start)
            self.assertIn("exec /bin/sh /Plugin/ssh32/start.sh", app_start)
            self.assertNotIn("/Plugin/apps/ssh32", runtime_start)
            # Explicit 4B8 permissions, including the nested key file.
            joined = "\n".join(transport.commands)
            self.assertIn("chmod 0700 /Plugin/ssh32 /Plugin/ssh32/dbd", joined)
            self.assertIn("chmod 0600 /Plugin/ssh32/dbd/authorized_keys", joined)
            self.assertIn("chmod 0755 /Plugin/ssh32/dropbear", joined)
            self.assertIn(zteplus_setup.BUSYBOX + " tail -n 5", joined)

    def test_failed_probe_leaves_telnet_untouched_and_no_row(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"}])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
            ])
            original = zteplus_setup.probe_ssh
            zteplus_setup.probe_ssh = lambda *a, **k: {"ok": False, "detail": "refused"}
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = zteplus_setup.cmd_bootstrap_ssh(
                        args, zteplus_setup.Console(io.StringIO()), transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            self.assertEqual(rc, 1)
            joined = " ".join(transport.commands)
            self.assertNotIn("TS_Enable 0", joined)
            self.assertIsNone(zteplus_setup.find_plugininfo_row(transport, "ssh32"))

    def test_probe_receives_effective_ssh_options(self):
        transport = FakeTransport(plugininfo=[])
        with tempfile.TemporaryDirectory() as tmp:
            args = zteplus_setup.build_parser().parse_args([
                "bootstrap-ssh", "--key-out", os.path.join(tmp, "k"),
                "--host", "192.168.5.1", "--ssh-user", "opsuser",
                "--ssh-port", "2222", "--bind-addr", "192.168.5.100",
                "--allow-unverified",
            ])
            seen = {}
            original = zteplus_setup.probe_ssh

            def fake_probe(transport_arg, key_path, host, **kwargs):
                seen.update(kwargs)
                seen["host"] = host
                return {"ok": True, "detail": "uid 0"}

            zteplus_setup.probe_ssh = fake_probe
            try:
                zteplus_setup.cmd_bootstrap_ssh(args, zteplus_setup.Console(io.StringIO()),
                                             transport=transport)
            finally:
                zteplus_setup.probe_ssh = original
            self.assertEqual(seen["user"], "opsuser")
            self.assertEqual(seen["port"], 2222)
            self.assertEqual(seen["bind_addr"], "192.168.5.100")


class TelnetTransportExitCodeTests(unittest.TestCase):
    class Shell:
        def __init__(self, output):
            self.output = output
            self.commands = []

        def run(self, command, deadline=None):
            self.commands.append(command)
            return self.output

    def test_non_zero_exit_status_propagates_and_sentinel_is_stripped(self):
        transport = zteplus_setup.TelnetTransport("192.168.5.1", "pw")
        transport._shell = self.Shell("hello\n__ZTEPLUS_RC__=7\n")
        rc, out, err = transport.run("false")
        self.assertEqual(rc, 7)
        self.assertEqual(out, "hello")
        self.assertEqual(err, "")
        self.assertIn("__ZTEPLUS_RC__", transport._shell.commands[-1])

    def test_missing_sentinel_fails_closed(self):
        transport = zteplus_setup.TelnetTransport("192.168.5.1", "pw")
        transport._shell = self.Shell("garbled\n")
        rc, _out, err = transport.run("true")
        self.assertEqual(rc, 1)
        self.assertIn("sentinel", err)


class PluginInfoFailClosedTests(unittest.TestCase):
    def test_read_error_raises_instead_of_returning_empty(self):
        class Broken(FakeTransport):
            def run(self, command, timeout=60):
                if command.startswith("sendcmd 1 DB p PluginInfo"):
                    return 1, "", "device busy"
                return super().run(command, timeout)

        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.plugininfo_rows(Broken())

    def test_unparseable_output_raises(self):
        class Broken(FakeTransport):
            def run(self, command, timeout=60):
                if command.startswith("sendcmd 1 DB p PluginInfo"):
                    return 0, "garbage without a table\n", ""
                return super().run(command, timeout)

        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.plugininfo_rows(Broken())

    def test_new_row_index_is_discovered_before_set(self):
        transport = FakeTransport(plugininfo=[{"row": 0, "ID": "uu"},
                                              {"row": 1, "ID": "wanchen"}])
        result = zteplus_setup.register_plugininfo(transport, "zteplus")
        self.assertEqual(result["row"], 2)
        self.assertTrue(result["plugininfo_created"])
        self.assertEqual(result["plugininfo_id"], "zteplus")
        # The addr command must precede every DB set for the new row.
        addr_index = next(i for i, c in enumerate(transport.commands)
                          if c.startswith("sendcmd 1 DB addr PluginInfo"))
        set_index = next(i for i, c in enumerate(transport.commands)
                         if c.startswith("sendcmd 1 DB set PluginInfo 2"))
        self.assertLess(addr_index, set_index)

    def test_restore_deletes_row_zero_when_created(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "zteplus",
             "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
        ])
        record = zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
            plugininfo_row=0, plugininfo_created=True,
            ssh_state={}, telnet_modified={"modified": False, "was_enabled": True},
            upgrade_switches_modified={"modified": False, "original": []},
            trusted_keys=[],
        )
        plan = zteplus_setup.plan_restore(record, tier="standard")
        zteplus_setup.execute_restore(transport, record, plan)
        self.assertIsNone(zteplus_setup.find_plugininfo_row(transport, "zteplus"))

    def test_restore_refuses_mismatched_startcmd(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "zteplus",
             "StartCMD": "/bin/sh /apps/apps/something-else/start.sh"},
        ])
        record = zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
            plugininfo_row=0, plugininfo_created=True,
            ssh_state={}, telnet_modified={"modified": False, "was_enabled": True},
            upgrade_switches_modified={"modified": False, "original": []},
            trusted_keys=[],
        )
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.execute_restore(transport, record,
                                       zteplus_setup.plan_restore(record, tier="standard"))

    def test_residue_check_blocks_last_telnet_close(self):
        transport = FakeTransport(plugininfo=[
            {"row": 0, "ID": "zteplus",
             "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
        ])
        record = zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
            plugininfo_row=0, plugininfo_created=True,
            ssh_state={}, telnet_modified={"modified": True, "was_enabled": False},
            upgrade_switches_modified={"modified": False, "original": []},
            trusted_keys=[],
        )
        plan = zteplus_setup.plan_restore(record, tier="full")
        with self.assertRaises(zteplus_setup.SetupError):
            zteplus_setup.execute_restore(
                transport, record, plan,
                verify_clean=lambda _t: {"ok": False, "residue": {"sec_guard": "1"}})
        joined = " ".join(transport.commands)
        self.assertNotIn("TS_Enable 0", joined)


class InstallRecordValidationTests(unittest.TestCase):
    def _record(self):
        return zteplus_setup.new_install_record(
            host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
            mode="hybrid", bind_addr="", backup_dir="b", created_paths=[],
            plugininfo_row=2, ssh_state={},
            telnet_modified={"modified": False, "was_enabled": True},
            upgrade_switches_modified={"modified": False, "original": []},
            trusted_keys=[],
        )

    def test_unsafe_created_path_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = self._record()
            record["created_paths"] = ["/etc/passwd"]
            path = os.path.join(tmp, "r.json")
            zteplus_setup.write_install_record(path, record)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.load_install_record(path)

    def test_unsafe_upgrade_switch_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = self._record()
            record["upgrade_switches"] = {
                "modified": True,
                "original": [["EvilTable", 0, "Shell", "1"]],
            }
            path = os.path.join(tmp, "r.json")
            zteplus_setup.write_install_record(path, record)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.load_install_record(path)

    def test_legacy_ssh32_key_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = self._record()
            record["ssh"] = {"installer_created_dir": True}
            record["ssh32"] = record.pop("ssh")
            path = os.path.join(tmp, "r.json")
            zteplus_setup.write_install_record(path, record)
            loaded = zteplus_setup.load_install_record(path)
            self.assertNotIn("ssh32", loaded)
            self.assertTrue(loaded["ssh"]["installer_created_dir"])


class CoreUpgradeBudgetTests(unittest.TestCase):
    def _xz(self, tmp, size):
        path = os.path.join(tmp, "core.xz")
        with open(path, "wb") as fh:
            fh.write(b"x" * size)
        return path

    def test_replace_in_place_when_atomic_peak_exceeds_floor(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._xz(tmp, 3 * zteplus_setup.MIB)
            free = 3 * zteplus_setup.MIB + zteplus_setup.FLASH_FLOOR_BYTES - 1
            plan = zteplus_setup.plan_core_upgrade(
                core="mihomo-lite", new_xz_path=path,
                history_dir=os.path.join(tmp, "hist"),
                free_bytes=free, old_size=2 * zteplus_setup.MIB,
            )
            self.assertTrue(plan["replace_in_place"])
            joined = " ".join(plan["commands"])
            self.assertIn("rm -f", joined)
            self.assertLess(joined.index("stop.sh"), joined.index("cp "))

    def test_impossible_budget_fails_before_writing(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._xz(tmp, 3 * zteplus_setup.MIB)
            with self.assertRaises(zteplus_setup.SetupError):
                zteplus_setup.plan_core_upgrade(
                    core="mihomo-lite", new_xz_path=path,
                    history_dir=os.path.join(tmp, "hist"),
                    free_bytes=3 * zteplus_setup.MIB,
                    old_size=1024,
                )

    def test_failed_verification_restores_previous_package(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core")
            transport = FakeTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"old-core",
            })
            rollback_started = {"yes": False}
            orig_put = transport.put

            def tracking_put(local_path, remote_path):
                if remote_path == zteplus_setup.staged_core_path("meow-rs"):
                    prior = [r for _l, r in transport.uploads
                             if r == zteplus_setup.staged_core_path("meow-rs")]
                    if prior:
                        rollback_started["yes"] = True
                return orig_put(local_path, remote_path)

            transport.put = tracking_put
            probe_calls = {"upgrade": 0, "rollback": 0}

            def fake_status(_transport, **kwargs):
                if not rollback_started["yes"]:
                    probe_calls["upgrade"] += 1
                    return {"ok": False, "detail": "not ready"}
                probe_calls["rollback"] += 1
                return {"ok": True, "mode": "hybrid", "safe_mode": False,
                        "driver": "meow-rs", "running": True, "version": "0.31.0"}

            with unittest.mock.patch.object(
                zteplus_setup, "verify_status_endpoint", side_effect=fake_status
            ):
                args = zteplus_setup.build_parser().parse_args([
                    "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                    "--backup-root", os.path.join(tmp, "backups"),
                    "--status-timeout", "0.04", "--status-interval", "0.01",
                ])
                with self.assertRaises(zteplus_setup.SetupError) as ctx:
                    zteplus_setup.cmd_upgrade_core(
                        args, zteplus_setup.Console(io.StringIO()), transport=transport)
            self.assertIn("restored", str(ctx.exception))
            self.assertGreaterEqual(probe_calls["upgrade"], 2)
            self.assertGreaterEqual(probe_calls["rollback"], 1)
            staged_uploads = [local for local, remote in transport.uploads
                              if remote == zteplus_setup.staged_core_path("meow-rs")]
            self.assertEqual(len(staged_uploads), 2)

    def test_upgrade_core_delayed_startup_succeeds_via_polling(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core-0312")
            attempts = {"n": 0}

            class DelayedStartTransport(FakeTransport):
                def run(self, command, timeout=60):
                    if "wget " in command:
                        attempts["n"] += 1
                        if attempts["n"] < 3:
                            return 1, "", "connection refused"
                        return 0, json.dumps({
                            "proxy_mode": "hybrid",
                            "safe_mode": False,
                            "core": {"driver": "meow-rs", "running": True,
                                     "version": "0.31.2"},
                        }), ""
                    return super().run(command, timeout)

            transport = DelayedStartTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"old-core-0311",
            })
            args = zteplus_setup.build_parser().parse_args([
                "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                "--expected-version", "0.31.2",
                "--status-timeout", "2.0", "--status-interval", "0.01",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            stream = io.StringIO()
            rc = zteplus_setup.cmd_upgrade_core(
                args, zteplus_setup.Console(stream), transport=transport)
            self.assertEqual(rc, 0)
            self.assertEqual(attempts["n"], 3)
            self.assertIn("status probe: OK", stream.getvalue())

    def test_upgrade_core_wrong_version_triggers_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core-stale")
            transport = FakeTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"old-core-good",
            })
            # FakeTransport reports version 0.31.1, but we expect 0.31.2.
            args = zteplus_setup.build_parser().parse_args([
                "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                "--expected-version", "0.31.2",
                "--status-timeout", "0.04", "--status-interval", "0.01",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            with self.assertRaises(zteplus_setup.SetupError) as ctx:
                zteplus_setup.cmd_upgrade_core(
                    args, zteplus_setup.Console(io.StringIO()), transport=transport)
            self.assertIn("restored", str(ctx.exception))
            self.assertIn("0.31.2", str(ctx.exception))
            staged_uploads = [r for _l, r in transport.uploads
                              if r == zteplus_setup.staged_core_path("meow-rs")]
            self.assertEqual(len(staged_uploads), 2)

    def test_upgrade_core_mid_upgrade_exception_triggers_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core-crash")
            failed_once = {"done": False}

            class FailingSwapTransport(FakeTransport):
                def run(self, command, timeout=60):
                    if (not failed_once["done"]
                            and command.startswith("mv ")
                            and ".new" in command):
                        failed_once["done"] = True
                        return 1, "", "I/O error on /Plugin"
                    return super().run(command, timeout)

            transport = FailingSwapTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"old-core-good",
            })
            args = zteplus_setup.build_parser().parse_args([
                "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                "--status-timeout", "0.2", "--status-interval", "0.01",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            with self.assertRaises(zteplus_setup.SetupError) as ctx:
                zteplus_setup.cmd_upgrade_core(
                    args, zteplus_setup.Console(io.StringIO()), transport=transport)
            self.assertTrue(failed_once["done"])
            self.assertIn("previous core restored", str(ctx.exception))
            staged_uploads = [r for _l, r in transport.uploads
                              if r == zteplus_setup.staged_core_path("meow-rs")]
            self.assertEqual(len(staged_uploads), 2)
            self.assertEqual(
                transport.get_data[zteplus_setup.staged_core_path("meow-rs")],
                b"old-core-good",
            )

    def test_upgrade_core_upload_exception_triggers_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            xz = os.path.join(tmp, "new.xz")
            with open(xz, "wb") as fh:
                fh.write(b"new-core-upload-err")
            transport = FakeTransport(get_data={
                zteplus_setup.CORE_DIR + "/meow-rs.xz": b"old-core-good",
            })
            calls = {"put": 0}
            orig_put = transport.put

            def flaky_put(local_path, remote_path):
                calls["put"] += 1
                if calls["put"] == 1:
                    raise zteplus_setup.SetupError("ssh upload interrupted")
                return orig_put(local_path, remote_path)

            transport.put = flaky_put
            args = zteplus_setup.build_parser().parse_args([
                "upgrade-core", "--core", "meow-rs", "--new-xz", xz,
                "--status-timeout", "0.2", "--status-interval", "0.01",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            with self.assertRaises(zteplus_setup.SetupError) as ctx:
                zteplus_setup.cmd_upgrade_core(
                    args, zteplus_setup.Console(io.StringIO()), transport=transport)
            self.assertEqual(calls["put"], 2)
            self.assertIn("previous core restored", str(ctx.exception))


class StatusEndpointTests(unittest.TestCase):
    def test_reads_ha_token_from_config(self):
        transport = FakeTransport()
        result = zteplus_setup.verify_status_endpoint(transport)
        self.assertTrue(result["ok"])
        self.assertEqual(result["driver"], "meow-rs")
        self.assertTrue(result["running"])
        self.assertEqual(result["version"], "0.31.1")
        self.assertIn("--header=", transport.commands[-1])

    def test_missing_core_fields_fail_closed(self):
        class Incomplete(FakeTransport):
            def run(self, command, timeout=60):
                if "wget " in command:
                    return 0, json.dumps({"proxy_mode": "hybrid"}), ""
                return super().run(command, timeout)

        result = zteplus_setup.verify_status_endpoint(Incomplete())
        self.assertFalse(result["ok"])
        self.assertIn("core", result["detail"])

    def test_missing_token_fails_closed(self):
        transport = FakeTransport(get_data={zteplus_setup.CONFIG_PATH: b"{}"})
        result = zteplus_setup.verify_status_endpoint(transport)
        self.assertFalse(result["ok"])
        self.assertIn("ha_token", result["detail"])

    def test_bypass_mode_passes_with_stopped_core_and_empty_version(self):
        class BypassTransport(FakeTransport):
            def run(self, command, timeout=60):
                if "wget " in command:
                    return 0, json.dumps({
                        "proxy_mode": "bypass",
                        "safe_mode": False,
                        "core": {
                            "driver": "meow-rs",
                            "running": False,
                            "version": "",
                        },
                        "updated_at": "2026-12-17T12:00:00Z",
                    }), ""
                return super().run(command, timeout)

        # Explicit mode="bypass" and inferred bypass from payload both succeed.
        res_explicit = zteplus_setup.verify_status_endpoint(
            BypassTransport(), mode="bypass")
        self.assertTrue(res_explicit["ok"], res_explicit)
        self.assertEqual(res_explicit["mode"], "bypass")
        self.assertFalse(res_explicit["running"])
        self.assertEqual(res_explicit["version"], "")

        res_inferred = zteplus_setup.verify_status_endpoint(BypassTransport())
        self.assertTrue(res_inferred["ok"], res_inferred)
        self.assertEqual(res_inferred["mode"], "bypass")

        # Asking for hybrid while router is in bypass must still fail.
        res_mismatch = zteplus_setup.verify_status_endpoint(
            BypassTransport(), mode="hybrid")
        self.assertFalse(res_mismatch["ok"])
        self.assertIn("does not match", res_mismatch["detail"])

    def test_proxy_modes_require_running_core_and_version(self):
        for proxy_mode in ("hybrid", "tun_only", "explicit"):
            class StoppedCore(FakeTransport):
                def run(self, command, timeout=60):
                    if "wget " in command:
                        return 0, json.dumps({
                            "proxy_mode": proxy_mode,
                            "safe_mode": False,
                            "core": {"driver": "meow-rs", "running": False, "version": "0.31.1"},
                        }), ""
                    return super().run(command, timeout)

            class EmptyVersion(FakeTransport):
                def run(self, command, timeout=60):
                    if "wget " in command:
                        return 0, json.dumps({
                            "proxy_mode": proxy_mode,
                            "safe_mode": False,
                            "core": {"driver": "meow-rs", "running": True, "version": ""},
                        }), ""
                    return super().run(command, timeout)

            class SafeModeTripped(FakeTransport):
                def run(self, command, timeout=60):
                    if "wget " in command:
                        return 0, json.dumps({
                            "proxy_mode": proxy_mode,
                            "safe_mode": True,
                            "core": {"driver": "meow-rs", "running": True, "version": "0.31.1"},
                        }), ""
                    return super().run(command, timeout)

            r_stopped = zteplus_setup.verify_status_endpoint(StoppedCore(), mode=proxy_mode)
            self.assertFalse(r_stopped["ok"], proxy_mode)
            self.assertIn("not running", r_stopped["detail"])

            r_empty = zteplus_setup.verify_status_endpoint(EmptyVersion(), mode=proxy_mode)
            self.assertFalse(r_empty["ok"], proxy_mode)
            self.assertIn("core.version", r_empty["detail"])

            r_safe = zteplus_setup.verify_status_endpoint(SafeModeTripped(), mode=proxy_mode)
            self.assertFalse(r_safe["ok"], proxy_mode)
            self.assertIn("safe_mode", r_safe["detail"])


class AuditHardeningTests(unittest.TestCase):
    """Regression tests for audit findings #03, #04A, #18, #20."""

    def test_sidestore_cleanup_matches_only_exact_br0_sidestore_accept_rules(self):
        # Must NOT contain broad grep matching any rule referencing 10.7.0.1/32.
        self.assertNotIn('grep -F -- "10.7.0.1/32"', zteplus_setup.SIDESTORE_CLEANUP)
        self.assertIn('grep -Fx -- "-A FORWARD $spec"', zteplus_setup.SIDESTORE_CLEANUP)
        for spec in (
            "-d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
            "-s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT",
        ):
            self.assertIn(spec, zteplus_setup.SIDESTORE_CLEANUP)

        # Simulate mixed FORWARD rules (ours + unrelated user VPN/custom rules).
        exact_targets = {"-A FORWARD " + s for s in zteplus_setup.SIDESTORE_FORWARD_SPECS}
        verify_re = re.compile(zteplus_setup.SIDESTORE_VERIFY_RE)
        owned_rules = [
            "-A FORWARD -d 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
            "-A FORWARD -s 10.7.0.1/32 -i sidestore -o br0 -j ACCEPT",
        ]
        foreign_rules = [
            "-A FORWARD -d 10.7.0.1/32 -i br0 -o wg0 -j ACCEPT",
            "-A FORWARD -s 10.7.0.1/32 -i wg0 -o br0 -j ACCEPT",
            "-A FORWARD -d 10.7.0.1/32 -i br0 -o sidestore -j DROP",
            "-A FORWARD -s 10.7.0.1/32 -i br0 -o sidestore -j ACCEPT",
            "-A FORWARD -d 10.7.0.1/32 -j ACCEPT",
        ]
        for line in owned_rules:
            self.assertIn(line, exact_targets, line)
            self.assertIsNotNone(verify_re.search(line), line)
        for line in foreign_rules:
            self.assertNotIn(line, exact_targets, line)
            self.assertIsNone(verify_re.search(line), line)

    def test_install_rejects_oversized_local_xz_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            # 16 MiB daemon + 5 MiB core on 22 MiB free breaches the 2.5 MiB GC floor,
            # even though fixed estimates (2.5 + 4.85 MiB) would have passed.
            daemon = os.path.join(tmp, "zteplus.xz")
            core = os.path.join(tmp, "meow-rs.xz")
            with open(daemon, "wb") as fh:
                fh.truncate(16 * zteplus_setup.MIB)
            with open(core, "wb") as fh:
                fh.truncate(5 * zteplus_setup.MIB)

            transport = FakeTransport(free_kib=22564)  # ~22.04 MiB free
            args = zteplus_setup.build_parser().parse_args([
                "install", "--host", "192.168.5.1",
                "--daemon", daemon, "--core-xz", core,
                "--skip-backup", "--skip-china-ip-rules",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            with self.assertRaises(zteplus_setup.SetupError) as ctx:
                zteplus_setup.cmd_install(
                    args, zteplus_setup.Console(io.StringIO()), transport=transport)
            self.assertIn("insufficient /Plugin space", str(ctx.exception))
            self.assertEqual(transport.uploads, [])

            # Dry-run with the same oversized local files must also reject (rc=1).
            dry_args = zteplus_setup.build_parser().parse_args([
                "install", "--dry-run", "--host", "192.168.5.1",
                "--daemon", daemon, "--core-xz", core,
                "--skip-china-ip-rules",
            ])
            stream = io.StringIO()
            rc = zteplus_setup.cmd_install(
                dry_args, zteplus_setup.Console(stream), transport=FakeTransport(free_kib=22564))
            self.assertEqual(rc, 1)
            self.assertIn("INSUFFICIENT", stream.getvalue())

    def test_install_bypass_mode_succeeds_with_stopped_core(self):
        class BypassInstallTransport(FakeTransport):
            def run(self, command, timeout=60):
                if "wget " in command:
                    return 0, json.dumps({
                        "proxy_mode": "bypass",
                        "safe_mode": False,
                        "core": {"driver": "meow-rs", "running": False, "version": ""},
                    }), ""
                return super().run(command, timeout)

        with tempfile.TemporaryDirectory() as tmp:
            daemon = os.path.join(tmp, "zteplus.xz")
            core = os.path.join(tmp, "meow-rs.xz")
            with open(daemon, "wb") as fh:
                fh.write(b"fake-daemon")
            with open(core, "wb") as fh:
                fh.write(b"fake-core")
            args = zteplus_setup.build_parser().parse_args([
                "install", "--host", "192.168.5.1", "--mode", "bypass",
                "--daemon", daemon, "--core-xz", core,
                "--skip-backup", "--skip-china-ip-rules",
                "--backup-root", os.path.join(tmp, "backups"),
            ])
            stream = io.StringIO()
            rc = zteplus_setup.cmd_install(
                args, zteplus_setup.Console(stream), transport=BypassInstallTransport())
            self.assertEqual(rc, 0)
            self.assertIn("mode=bypass", stream.getvalue())

    def test_restore_config_bin_reports_pending_manual_not_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            record = zteplus_setup.new_install_record(
                host="192.168.5.1", firmware="V1.0.0.4B8.8000", core="meow-rs",
                mode="hybrid", bind_addr="",
                backup_dir="backups/20261213-120000-stock",
                created_paths=["/Plugin/zteplus", "/Plugin/apps/zteplus"],
                plugininfo_row=1, plugininfo_created=True,
                ssh_state={"installer_created_dir": False, "installer_created_row": False},
                telnet_modified={"modified": False, "was_enabled": True},
                upgrade_switches_modified={"modified": False, "original": []},
                trusted_keys=[],
            )
            plan = zteplus_setup.plan_restore(
                record, tier="full", restore_config_bin=True)
            transport = FakeTransport(plugininfo=[
                {"row": 1, "ID": "zteplus",
                 "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
            ])
            result = zteplus_setup.execute_restore(
                transport, record, plan, verify_clean=zteplus_setup.verify_restore_clean)
            self.assertFalse(
                any("config.bin" in step for step in result["executed"]),
                result["executed"],
            )
            self.assertEqual(len(result["pending_manual"]), 1)
            manual_item = result["pending_manual"][0]
            self.assertIn("config.bin", manual_item["step"])
            self.assertEqual(
                manual_item["config_bin"], "backups/20261213-120000-stock/config.bin")
            self.assertIn("恢复用户配置", manual_item["note"])

            # Verify CLI output prints the manual instructions explicitly and
            # does not claim config.bin was executed.
            rec_path = os.path.join(tmp, "install-record.json")
            zteplus_setup.write_install_record(rec_path, record)
            stream = io.StringIO()
            args = zteplus_setup.build_parser().parse_args([
                "restore-stock", "--record", rec_path,
                "--tier", "full", "--confirm-full-stock", "--restore-config-bin",
            ])
            transport2 = FakeTransport(plugininfo=[
                {"row": 1, "ID": "zteplus",
                 "StartCMD": "/bin/sh /apps/apps/zteplus/start.sh"},
            ])
            rc = zteplus_setup.cmd_restore_stock(
                args, zteplus_setup.Console(stream), transport=transport2)
            self.assertEqual(rc, 0)
            output = stream.getvalue()
            executed_line = next(
                (ln for ln in output.splitlines() if ln.startswith("executed:")), ""
            )
            self.assertNotIn("config.bin", executed_line)
            self.assertIn("manual action required", output)
            self.assertIn("backups/20261213-120000-stock/config.bin", output)
            self.assertIn("恢复用户配置", output)


class StarterRulesTests(unittest.TestCase):
    def test_pinned_china_rules_download_is_verified(self):
        with tempfile.TemporaryDirectory() as tmp:
            destination = os.path.join(tmp, "china-ip.mrs")
            with unittest.mock.patch.object(
                zteplus_setup, "CHINA_IP_RULES_SHA256",
                zteplus_setup.sha256_bytes(CHINA_RULES_FIXTURE),
            ), unittest.mock.patch.object(
                zteplus_setup.urllib.request, "urlopen", return_value=io.BytesIO(CHINA_RULES_FIXTURE),
            ) as download:
                zteplus_setup.stage_china_ip_rules(destination)
            download.assert_called_once()
            with open(destination, "rb") as fh:
                self.assertEqual(fh.read(), CHINA_RULES_FIXTURE)

    def test_china_rules_install_plan_can_describe_offline_fallback(self):
        included = zteplus_setup.install_plan()
        skipped = zteplus_setup.install_plan(include_china_ip_rules=False)
        self.assertIn(zteplus_setup.CHINA_IP_RULES_PATH, [item["path"] for item in included])
        self.assertNotIn(zteplus_setup.CHINA_IP_RULES_PATH, [item["path"] for item in skipped])

    def test_starter_ads_file_is_staged_and_tiny(self):
        with tempfile.TemporaryDirectory() as tmp:
            daemon = os.path.join(tmp, "zteplus.xz")
            core = os.path.join(tmp, "meow-rs.xz")
            with open(daemon, "wb") as fh:
                fh.write(b"d")
            with open(core, "wb") as fh:
                fh.write(b"c")
            args = zteplus_setup.build_parser().parse_args([
                "install", "--dry-run", "--daemon", daemon, "--core-xz", core,
                "--skip-china-ip-rules"])
            staging = tempfile.mkdtemp()
            try:
                uploads = zteplus_setup._collect_uploads(
                    args, zteplus_setup.Console(io.StringIO()), staging)
                rules = [(local, remote) for local, remote, _d in uploads
                         if remote == zteplus_setup.RULES_DIR + "/ads.txt"]
                self.assertEqual(len(rules), 1)
                local, _remote = rules[0]
                self.assertLess(os.path.getsize(local), 512)
                with open(local, encoding="utf-8") as fh:
                    self.assertTrue(fh.read().startswith("#"))
            finally:
                zteplus_setup._cleanup_staging(staging)

    def test_budget_uses_actual_panel_bytes(self):
        plan = zteplus_setup.budget_plan(
            "meow-rs", 22 * zteplus_setup.MIB, panel_bytes=4 * zteplus_setup.MIB)
        self.assertEqual(plan["items"]["panel"], 4 * zteplus_setup.MIB)


class XmlEditTests(unittest.TestCase):
    def test_value_is_escaped_and_stays_inside_the_row(self):
        xml = SAMPLE_XML.decode()
        updated, applied = zteplus_setup._set_xml_field(
            xml, "TelnetCfg", "TS_UPwd", 'a&b"<c>')
        self.assertTrue(applied)
        self.assertIn("&amp;", updated)
        self.assertIn("&quot;", updated)
        self.assertIn("&lt;", updated)
        self.assertNotIn('val="a&b', updated)
        # Still well-formed and the DM is inside the first <Row>.
        import xml.etree.ElementTree as ET
        root = ET.fromstring(updated)
        row = root.find("./Tbl[@name='TelnetCfg']/Row")
        self.assertIsNotNone(row)
        values = {dm.get("name"): dm.get("val") for dm in row.findall("DM")}
        self.assertEqual(values["TS_UPwd"], 'a&b"<c>')

    def test_new_field_is_inserted_before_row_close(self):
        xml = SAMPLE_XML.decode()
        updated, applied = zteplus_setup._set_xml_field(xml, "TelnetCfg", "NewField", "v")
        self.assertTrue(applied)
        row_body = updated.split("<Row", 1)[1].split("</Row>", 1)[0]
        self.assertIn('name="NewField"', row_body)
        self.assertNotIn('name="NewField"', updated.split("</Tbl>", 1)[1])


# ---------------------------------------------------------------------------
# CLI parser
# ---------------------------------------------------------------------------
class ParserTests(unittest.TestCase):
    def test_all_subcommands_parse(self):
        parser = zteplus_setup.build_parser()
        for argv in (
            ["preflight"],
            ["gen-telnet-cfg", "--config-bin", "x", "--out", "y"],
            ["bootstrap-ssh", "--key-out", "k"],
            ["install", "--dry-run"],
            ["upgrade-core", "--new-xz", "c.xz"],
            ["rollback-core"],
            ["restore-stock", "--record", "r.json"],
        ):
            args = parser.parse_args(argv)
            self.assertTrue(callable(args.func))

    def test_bind_addr_option(self):
        args = zteplus_setup.build_parser().parse_args(
            ["install", "--bind-addr", "192.168.5.100", "--dry-run"])
        self.assertEqual(args.bind_addr, "192.168.5.100")

    def test_keep_telnet_default_off(self):
        args = zteplus_setup.build_parser().parse_args(["bootstrap-ssh", "--key-out", "k"])
        self.assertFalse(args.keep_telnet)


if __name__ == "__main__":
    unittest.main()
