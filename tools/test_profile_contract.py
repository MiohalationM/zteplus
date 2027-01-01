"""Check public profile metadata against both registries without running Go."""
import json
import os
import re
import sys
import unittest

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TOOLS_DIR)
CONTRACT_PATH = os.path.join(REPO_ROOT, "docs", "devices", "profiles-contract.json")
GO_PROFILE_PATH = os.path.join(REPO_ROOT, "companion", "core", "ztecfg", "profile.go")

sys.path.insert(0, TOOLS_DIR)
import zte_cfg  # noqa: E402

ALLOWED_FIELDS = {
    "id",
    "board",
    "aliases",
    "min_firmware",
    "support_tier",
    "autostart",
}
VERIFIED_IDS = {"be5100", "sr7110", "sr7310", "sr7410", "e2631", "sr7011", "sr7420", "sr1010", "sr6110", "sr6001t", "e2631t"}
REQUIRED_GO_STRUCT_FIELDS = {
    "ID",
    "BoardType",
    "Aliases",
    "FirmwareMin",
    "NoPluginPlatform",
    "LitePlatform",
    "AutostartMode",
}


def _load_contract():
    with open(CONTRACT_PATH, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _extract_go_default_profiles(source):
    """Parse top-level entries inside ``var defaultProfiles = []DeviceProfile{...}``."""
    marker = "var defaultProfiles = []DeviceProfile{"
    start = source.find(marker)
    if start < 0:
        raise AssertionError("defaultProfiles slice not found in profile.go")
    pos = start + len(marker)
    depth = 1
    end = None
    for idx in range(pos, len(source)):
        ch = source[idx]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end = idx
                break
    if end is None:
        raise AssertionError("unterminated defaultProfiles slice in profile.go")

    body = source[pos:end]
    blocks = []
    cur_depth = 0
    block_start = None
    for idx, ch in enumerate(body):
        if ch == "{":
            if cur_depth == 0:
                block_start = idx
            cur_depth += 1
        elif ch == "}":
            cur_depth -= 1
            if cur_depth == 0 and block_start is not None:
                blocks.append(body[block_start:idx + 1])
                block_start = None
    return blocks


def _go_string_constants(source):
    """Read literal string constants from single and grouped Go declarations."""
    constants = {}
    for decl in re.finditer(r"^const\s+(?:\((.*?)\)|([^\n]+))", source, re.M | re.S):
        body = decl.group(1) if decl.group(1) is not None else decl.group(2)
        for name, value in re.findall(r'^\s*(\w+)(?:\s+string)?\s*=\s*"([^"]*)"', body, re.M):
            constants[name] = value
    return constants


def _parse_go_profile_block(block, constants):
    def _str_field(name):
        m = re.search(rf'\b{name}:\s*(?:"([^"]*)"|(\w+))\s*[,}}]', block)
        if not m:
            return None
        if m.group(1) is not None:
            return m.group(1)
        return constants[m.group(2)]

    def _bool_field(name):
        m = re.search(rf"\b{name}:\s*(true|false)\b", block)
        return m.group(1) == "true" if m else False

    aliases = []
    m = re.search(r"\bAliases:\s*\[\]string\{([^}]*)\}", block)
    if m:
        aliases = re.findall(r'"([^"]+)"', m.group(1))

    shared_devinfo_models = []
    m = re.search(r"\bSharedDevInfoModels:\s*\[\]string\{([^}]*)\}", block)
    if m:
        shared_devinfo_models = re.findall(r'"([^"]+)"', m.group(1))

    shared_board_types = []
    m = re.search(r"\bSharedBoardTypes:\s*\[\]string\{([^}]*)\}", block)
    if m:
        shared_board_types = re.findall(r'"([^"]+)"', m.group(1))

    no_plugin = _bool_field("NoPluginPlatform")
    lite = _bool_field("LitePlatform")
    if lite:
        tier = "lite_beta"
    elif no_plugin:
        tier = "tier1_config"
    else:
        tier = "full"

    mode = (_str_field("AutostartMode") or "").strip().lower()
    return {
        "id": _str_field("ID"),
        "board": _str_field("BoardType"),
        "aliases": aliases,
        "shared_devinfo_models": shared_devinfo_models,
        "shared_board_types": shared_board_types,
        "min_firmware": _str_field("FirmwareMin"),
        "support_tier": tier,
        "autostart": mode or ("owdpts" if lite else "plugininfo"),
    }


def _extract_go_struct_fields(source):
    m = re.search(r"type DeviceProfile struct \{(.*?)\n\}", source, re.DOTALL)
    if not m:
        raise AssertionError("DeviceProfile struct definition not found in profile.go")
    fields = set()
    for line in m.group(1).splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        tok = stripped.split()[0]
        if re.fullmatch(r"[A-Z][A-Za-z0-9_]*", tok):
            fields.add(tok)
    return fields


class ProfileContractTests(unittest.TestCase):
    def test_contract_schema_is_public_whitelist_only(self):
        doc = _load_contract()
        self.assertEqual(doc.get("schema_version"), 1)
        profiles = doc.get("profiles")
        self.assertIsInstance(profiles, list)
        self.assertGreaterEqual(len(profiles), 6)
        self.assertEqual(profiles[0]["id"], "be5100")

        seen = set()
        for entry in profiles:
            self.assertEqual(set(entry.keys()), ALLOWED_FIELDS, entry)
            self.assertIsInstance(entry["aliases"], list)
            seen.add(entry["id"])
        self.assertEqual(len(seen), len(profiles), "duplicate contract IDs")
        self.assertLessEqual(VERIFIED_IDS, seen)

        by_id = {p["id"]: p for p in profiles}
        self.assertEqual(by_id["e2631"]["autostart"], "owdpts")
        self.assertEqual(by_id["e2631"]["support_tier"], "lite_beta")
        self.assertEqual(by_id["sr6110"]["board"], "SR6110")
        self.assertEqual(by_id["sr6110"]["min_firmware"], "V1.0.0.5B7.8000")
        self.assertEqual(by_id["sr6110"]["autostart"], "owdpts")
        self.assertEqual(by_id["sr6110"]["support_tier"], "lite_beta")
        self.assertEqual(by_id["sr6211"]["board"], "SR6211")
        self.assertEqual(by_id["sr6211"]["min_firmware"], "V1.0.0.7B6.8000")
        self.assertEqual(by_id["sr6211"]["autostart"], "owdpts")
        self.assertEqual(by_id["sr6211"]["support_tier"], "lite_beta")
        self.assertEqual(by_id["sr6001t"]["board"], "SR6001T")
        self.assertEqual(by_id["sr6001t"]["min_firmware"], "V1.0.0.4B3.8000")
        self.assertEqual(by_id["sr6001t"]["support_tier"], "tier1_config")
        self.assertEqual(by_id["sr6001t"]["autostart"], "none")
        self.assertEqual(by_id["e2631t"]["board"], "E2631T")
        self.assertEqual(by_id["e2631t"]["min_firmware"], "V1.0.0.8B6.8000")
        self.assertEqual(by_id["e2631t"]["support_tier"], "tier1_config")
        self.assertEqual(by_id["e2631t"]["autostart"], "none")
        self.assertEqual(by_id["sr6105"]["board"], "SR6105")
        self.assertEqual(by_id["sr6105"]["min_firmware"], "V1.0.0.6B5.8000")
        self.assertEqual(by_id["sr6105"]["support_tier"], "lite_beta")
        self.assertEqual(by_id["sr6105"]["autostart"], "owdpts")
        self.assertEqual(by_id["sr7011"]["autostart"], "qduu")
        self.assertEqual(by_id["sr7011"]["support_tier"], "full")
        self.assertEqual(by_id["sr7115"]["board"], "SR7115")
        self.assertEqual(by_id["sr7115"]["min_firmware"], "V1.0.0.4B8.8000")
        self.assertEqual(by_id["sr7115"]["support_tier"], "full")
        self.assertEqual(by_id["sr7115"]["autostart"], "plugininfo")
        self.assertEqual(by_id["e2633"]["board"], "E2633")
        self.assertEqual(by_id["e2633"]["min_firmware"], "V1.0.9")
        self.assertEqual(by_id["e2633"]["support_tier"], "lite_beta")
        self.assertEqual(by_id["e2633"]["autostart"], "plugindaemon")

    def test_python_zte_cfg_matches_contract_exactly(self):
        contract = _load_contract()["profiles"]
        py_profiles = zte_cfg.default_profiles()

        self.assertEqual(len(py_profiles), len(contract))
        self.assertEqual(py_profiles[0]["id"], "be5100")

        py_by_id = {p["id"]: p for p in py_profiles}
        self.assertEqual(set(py_by_id.keys()), {c["id"] for c in contract})

        for c in contract:
            pid = c["id"]
            p = py_by_id[pid]
            self.assertEqual(p["board_type"], c["board"], pid)
            self.assertEqual(sorted(p.get("aliases") or []), sorted(c["aliases"]), pid)
            self.assertEqual(p["firmware_min"], c["min_firmware"], pid)
            self.assertEqual(zte_cfg._support_tier(p), c["support_tier"], pid)
            self.assertEqual(zte_cfg._autostart_mode(p), c["autostart"], pid)

    def test_go_profile_readonly_field_and_contract_crosscheck(self):
        with open(GO_PROFILE_PATH, "r", encoding="utf-8") as fh:
            source = fh.read()

        struct_fields = _extract_go_struct_fields(source)
        missing_fields = REQUIRED_GO_STRUCT_FIELDS - struct_fields
        self.assertFalse(missing_fields, f"missing DeviceProfile fields: {sorted(missing_fields)}")

        constants = _go_string_constants(source)
        self.assertEqual(constants["FirmwareMin"], zte_cfg.FIRMWARE_MIN)
        go_profiles = [_parse_go_profile_block(b, constants) for b in _extract_go_default_profiles(source)]
        self.assertGreaterEqual(len(go_profiles), 6)
        self.assertEqual(go_profiles[0]["id"], "be5100")

        contract = _load_contract()["profiles"]
        py_by_id = {p["id"]: p for p in zte_cfg.default_profiles()}
        go_by_id = {p["id"]: p for p in go_profiles}
        self.assertEqual(len(go_by_id), len(go_profiles), "duplicate Go profile IDs")
        self.assertEqual(set(go_by_id.keys()), {c["id"] for c in contract})

        for c in contract:
            pid = c["id"]
            g = go_by_id[pid]
            self.assertEqual(g["board"], c["board"], pid)
            self.assertEqual(sorted(g["aliases"]), sorted(c["aliases"]), pid)
            self.assertEqual(
                sorted(g["shared_devinfo_models"]),
                sorted(py_by_id[pid].get("shared_devinfo_models") or []),
                pid,
            )
            self.assertEqual(
                sorted(g["shared_board_types"]),
                sorted(py_by_id[pid].get("shared_board_types") or []),
                pid,
            )
            self.assertEqual(g["min_firmware"], c["min_firmware"], pid)
            self.assertEqual(g["support_tier"], c["support_tier"], pid)
            self.assertEqual(g["autostart"], c["autostart"], pid)

    def test_new_profile_with_its_own_minimum_constant(self):
        source = """
const (
    TestMinimum string = "V2.0.0.1B2.8000"
)
var defaultProfiles = []DeviceProfile{
    {ID: "fixture", BoardType: "TEST", FirmwareMin: TestMinimum},
}
"""
        block, = _extract_go_default_profiles(source)
        profile = _parse_go_profile_block(block, _go_string_constants(source))
        self.assertEqual(profile["min_firmware"], "V2.0.0.1B2.8000")
        self.assertEqual(profile["autostart"], "plugininfo")


if __name__ == "__main__":
    unittest.main()
