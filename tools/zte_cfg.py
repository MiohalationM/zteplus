"""ZTE Type-4 config container: decode, key discovery, byte-exact re-encode.

Format confirmed on this device (backup head 01 02 03 04 | 00 00 00 04):
  0..60    outer payload header, 15x uint32 BE (magic, type=4, ...)
  60..72   3x uint32 BE: plain_size, cipher_size, more
  72..     AES-256-CBC ciphertext, key=sha256(KEY_STR), iv=sha256(IV_STR)[:16]
  decrypted plaintext:
    0..24    6x uint32 BE (magic, 0, xml_size, cumulative_compressed, chunk_size, crc)
    24..28   crc32 of the first 24 bytes
    28..60   32 bytes zero padding
    60..     12-byte chunk headers + zlib chunks, last chunk flagged with 0
"""
import argparse
import re
import struct
import sys
import zlib

from aes_pure import cbc_decrypt, cbc_encrypt

MAGIC = 0x01020304
LIMIT = 8 * 1024 * 1024
# An independent absolute ceiling for decompressed XML.  Header size fields are
# attacker-controlled in a restored backup, so they are never trusted alone.
MAX_XML = 16 * 1024 * 1024

FIRMWARE_MIN = "V1.0.0.4B8.8000"

# Public model-wide constants (upstream mkst/zte-config-utility, examples/auto.py
# and real-hardware verification on ZXSLC SR7100 / SR7011 / SR7410).
# These are format constants, not device credentials.
KEY_CANDIDATES = [
    ("SR7110Key80718010", "SR7110Iv80718010"),
    ("SR7110Key80748010", "SR7110Iv80748010"),
    ("SR7100Key80718010", "SR7100Iv80718010"),
    ("SR7100Key80748010", "SR7100Iv80748010"),
    ("SR7115Key80718010", "SR7115Iv80718010"),
    ("SR7010Key80718010", "SR7010Iv80718010"),
    ("SR7410Key80748010", "SR7410Iv80748010"),
    ("SR7420Key80748010", "SR7420Iv80748010"),
]

# Device profile registry mirroring companion/core/ztecfg/profile.go.
# Keep be5100 first as the reference device.
DEVICE_PROFILES = [
    {
        "id": "be5100",
        "display_name": "中兴巡天 BE5100（ZXSLC SR7100）",
        "model": "BE5100 / ZXSLC SR7100",
        "board_type": "SR7100",
        "keys": [kp for kp in KEY_CANDIDATES if kp[0] != "SR7010Key80718010"],
        "chunk_size": 65536,
        "firmware_min": FIRMWARE_MIN,
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr7410",
        "display_name": "中兴问天 BE7200 Pro+（ZXSLC SR7410）",
        "model": "BE7200 Pro+ / ZXSLC SR7410",
        "board_type": "SR7410",
        "keys": [
            ("SR7410Key80748010", "SR7410Iv80748010"),
        ],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.7B4.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr7310",
        "display_name": "中兴问天 BE6800 Pro+（ZXSLC SR7310）",
        "model": "BE6800 Pro+ / ZXSLC SR7310",
        "board_type": "SR7310",
        "keys": [
            ("SR7110Key80718010", "SR7110Iv80718010"),
        ],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.4B8.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr7110",
        "display_name": "中兴巡天 BE5100 Pro+（ZXSLC SR7110）",
        "model": "BE5100 Pro+ / ZXSLC SR7110",
        "board_type": "E3710P",
        "aliases": ["SR7110"],
        "keys": [
            ("SR7110Key80718010", "SR7110Iv80718010"),
        ],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.4B8.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr7011",
        "display_name": "中兴巡天 BE3600 Pro（ZXSLC SR7011）",
        "model": "BE3600 Pro / ZXSLC SR7011",
        "board_type": "SR7011",
        "aliases": ["SR7010", "BE3600Pro", "BE3600"],
        "keys": [
            ("SR7010Key80718010", "SR7010Iv80718010"),
        ],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.2B4.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "qd_boot_platform": True,
        "autostart_mode": "qduu",
    },
    {
        "id": "e2631",
        "display_name": "中兴巡天 AX3000（ZXHN E2631）",
        "model": "AX3000 / ZXHN E2631",
        "board_type": "E1630",
        "aliases": ["E2631"],
        "keys": [
            ("E2631Key13515211", "E2631Iv13515211"),
        ],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.7B6.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "no_plugin_platform": True,
        "lite_platform": True,
    },
    {
        "id": "sr7420",
        "display_name": "中兴问天 BE7200 Max（ZXSLC SR7420）",
        "model": "BE7200 Max / ZXSLC SR7420",
        "board_type": "SR7420",
        "aliases": ["BE7200Max"],
        # Stock 2B4 exports share the Pro+ format. DevInfo identifies the Max.
        "keys": [("SR7410Key80748010", "SR7410Iv80748010")],
        "declared_keys_only": True,
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.2B4.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr1010",
        "display_name": "中兴星云 MAX（ZXSLC SR1010）",
        "model": "星云 MAX / ZXSLC SR1010",
        "board_type": "SR1010",
        "aliases": ["星云MAX", "NebulaMax"],
        "keys": [("SR1010Key05100001", "SR1010Iv05100001")],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.2B7.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
    },
    {
        "id": "sr6110",
        "display_name": "中兴巡天 AX3000 Pro+（ZXSLC SR6110）",
        "model": "AX3000 Pro+ / ZXSLC SR6110",
        "board_type": "SR6110",
        "aliases": ["AX3000Pro+", "AX3000 Pro+", "巡天AX3000Pro+"],
        "keys": [("SR6110Key80618010", "SR6110Iv80618010")],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.5B7.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "no_plugin_platform": True,
        "lite_platform": True,
        "autostart_mode": "owdpts",
    },
    {
        "id": "sr6211",
        "display_name": "中兴 AX5400 Pro+（ZXSLC SR6211）",
        "model": "AX5400 Pro+ / ZXSLC SR6211",
        "board_type": "SR6211",
        "aliases": ["AX5400Pro+", "AX5400 Pro+", "中兴AX5400Pro+"],
        "keys": [("SR6211Key18416211", "SR6211Iv18416211")],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.7B6.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "no_plugin_platform": True,
        "lite_platform": True,
        "autostart_mode": "owdpts",
    },
    {
        "id": "sr6001t",
        "display_name": "中兴巡天青春版 AX1500（ZXSLC SR6001_T）",
        "model": "巡天青春版 AX1500 / ZXSLC SR6001_T",
        "board_type": "SR6001T",
        "aliases": ["SR6001_T", "巡天青春版AX1500", "AX1500"],
        "keys": [("SR6001Key80608001", "SR6001Iv80608001")],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.4B3.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "no_plugin_platform": True,
        "lite_platform": False,
        "autostart_mode": "none",
    },
    {
        "id": "e2631t",
        "display_name": "中兴巡天 AX3000T（ZXHN E2631_T）",
        "model": "巡天 AX3000T / ZXHN E2631_T",
        "board_type": "E2631T",
        "aliases": ["E2631_T", "巡天AX3000T", "AX3000T"],
        "keys": [("E2631Key80268031", "E2631Iv80268031")],
        "chunk_size": 65536,
        "firmware_min": "V1.0.0.8B6.8000",
        "telnet_table": "TelnetCfg",
        "port_control_table": "PortControl",
        "port_control_server": "TELNET",
        "no_plugin_platform": True,
        "lite_platform": False,
        "autostart_mode": "none",
    },
]

_EXPLICIT_BOARD_RE = re.compile(r"\b(?:SR|E)\d{4}(?:[A-Z0-9]|_[A-Z0-9])*\b", re.ASCII)
_FIRMWARE_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$", re.ASCII)
_DEVINFO_TBL_RE = re.compile(r'<Tbl\b[^>]*\bname="DevInfo"[^>]*>.*?</Tbl>', re.DOTALL)
_DM_TAG_RE = re.compile(r"""<DM\b(?:[^>"']|"[^"]*"|'[^']*')*>""")
_XML_NAME_ATTR_RE = re.compile(r'\sname="([^"]+)"')
_XML_VAL_ATTR_RE = re.compile(r'\sval="([^"]*)"')


def default_profiles():
    """Return shallow copies of all built-in device profiles (be5100 first)."""
    out = []
    for p in DEVICE_PROFILES:
        cp = dict(p)
        cp["keys"] = list(p["keys"])
        cp["aliases"] = list(p.get("aliases") or [])
        out.append(cp)
    return out


def profile_by_id(profile_id):
    """Look up a registered device profile by its stable ID (case-insensitive)."""
    want = (profile_id or "").strip().lower()
    if not want:
        return None
    for p in default_profiles():
        if p["id"].lower() == want:
            return p
    return None


def profile_by_board_or_model(model="", board_type=""):
    """Match a registered profile from /proc/capability/boardtype or Web model.

    BoardType and aliases are checked before loose model tokens, and within each
    tier the longest matching token wins so sibling models like 'BE5100 Pro+'
    are never shadowed by shorter prefixes such as 'BE5100'.
    """
    board_upper = (board_type or "").strip().upper()
    model_upper = (model or "").strip().upper()
    profiles = default_profiles()

    def _match_longest(haystack, tokens_fn):
        has_board_code = _EXPLICIT_BOARD_RE.search(haystack)
        best = None
        best_len = 0
        for p in profiles:
            for raw_tok in tokens_fn(p):
                tok = (raw_tok or "").strip().upper()
                if has_board_code and not _EXPLICIT_BOARD_RE.search(tok):
                    continue
                if tok and len(tok) > best_len and re.search(
                    rf"(?<![A-Z0-9_]){re.escape(tok)}(?![A-Z0-9_])", haystack
                ):
                    best = p
                    best_len = len(tok)
        return best

    def _board_tokens(p):
        toks = []
        if p.get("board_type"):
            toks.append(p["board_type"])
        toks.extend(p.get("aliases") or [])
        return toks

    def _model_tokens(p):
        return (p.get("model") or "").split("/")

    if board_upper:
        hit = _match_longest(board_upper, _board_tokens)
        if hit is not None or _EXPLICIT_BOARD_RE.search(board_upper):
            return hit
    if model_upper:
        hit = _match_longest(model_upper, _board_tokens)
        if hit is not None or _EXPLICIT_BOARD_RE.search(model_upper):
            return hit
        hit = _match_longest(model_upper, _model_tokens)
        if hit is not None:
            return hit
    return None


def profile_accepts_key(profile, key_str):
    """Return True if key_str is an accepted Type-4 container key for profile."""
    if not profile:
        return False
    want = (key_str or "").strip()
    if not want:
        return False
    want_upper = want.upper()
    keys = profile.get("keys") or []
    if keys and keys[0][0].strip().upper() == want_upper:
        return True
    bt = (profile.get("board_type") or "").strip().upper()
    if not profile.get("declared_keys_only") and bt and want_upper.startswith(bt):
        return True
    for kp in keys:
        if kp[0].strip().upper() != want_upper:
            continue
        if len(bt) >= 4 and len(want_upper) >= 4 and bt.startswith("SR") and want_upper.startswith("SR"):
            if bt[:4] != want_upper[:4]:
                continue
        return True
    return False


def profile_hint_from_xml(xml_doc, key_str=""):
    """Inspect DevInfo ModelName/ProductClass/HostName to identify sibling models.

    Handles arbitrary XML attribute ordering on both <Tbl> and <DM> tags, and
    verifies key ownership via profile_accepts_key when key_str is provided.
    """
    if isinstance(xml_doc, (bytes, bytearray)):
        text = xml_doc.decode("utf-8", errors="ignore")
    else:
        text = str(xml_doc or "")
    m = _DEVINFO_TBL_RE.search(text)
    if not m:
        return None
    fields = {}
    for tag in _DM_TAG_RE.findall(m.group(0)):
        nm = _XML_NAME_ATTR_RE.search(tag)
        vm = _XML_VAL_ATTR_RE.search(tag)
        if nm and vm:
            fields[nm.group(1)] = vm.group(1).strip()
    for field in ("ModelName", "ProductClass", "HostName"):
        val = fields.get(field, "")
        if not val:
            continue
        matched = profile_by_board_or_model(val, "")
        if matched and (not key_str or profile_accepts_key(matched, key_str)):
            return matched
    return None


def profile_by_key(key_str):
    """Map a discovered Type-4 container key string back to its owning profile.

    Checks each profile's primary key (keys[0]) and exact board_type prefix
    before secondary fallback keys so SR7410Key80748010 maps to sr7410 (never
    shadowed by be5100's catch-all list). A board prefix alone cannot
    identify an undeclared format on a declared-keys-only device.
    """
    want = (key_str or "").strip()
    if not want:
        return None
    want_upper = want.upper()
    profiles = default_profiles()
    # 1) Primary key match.
    for p in profiles:
        keys = p.get("keys") or []
        if keys and keys[0][0].strip().upper() == want_upper:
            return p
    # 2) Exact board_type prefix match.
    for p in profiles:
        bt = (p.get("board_type") or "").strip().upper()
        if not p.get("declared_keys_only") and bt and want_upper.startswith(bt):
            return p
    # 3) Secondary key match within the same SRxx family.
    for p in profiles:
        bt = (p.get("board_type") or "").strip().upper()
        for kp in (p.get("keys") or [])[1:]:
            if kp[0].strip().upper() != want_upper:
                continue
            if len(bt) >= 4 and len(want_upper) >= 4 and bt.startswith("SR") and want_upper.startswith("SR"):
                if bt[:4] != want_upper[:4]:
                    continue
            return p
    return None


def parse_firmware(value):
    """Convert a stock version string into a comparable 7-int tuple, or None."""
    m = _FIRMWARE_RE.match((value or "").strip())
    if not m:
        return None
    nums = []
    for i in (1, 2, 3, 4, 6, 7):
        digits = m.group(i).lstrip("0") or "0"
        # Match Go's atoi limit without converting unbounded input.
        if len(digits) > 10:
            return None
        number = int(digits)
        if number > 1 << 30:
            return None
        nums.append(number)
    nums.insert(4, ord(m.group(5)[0].upper()) if m.group(5) else 0)
    return tuple(nums)


def compare_firmware(current, minimum):
    """Return -1, 0, or +1 comparing two stock firmware strings."""
    cur = parse_firmware(current)
    req = parse_firmware(minimum)
    if cur is None or req is None:
        a = (current or "").strip().lower()
        b = (minimum or "").strip().lower()
        return -1 if a < b else (1 if a > b else 0)
    return -1 if cur < req else (1 if cur > req else 0)


def firmware_supported(version, minimum=FIRMWARE_MIN):
    """Return True if version is at or above minimum."""
    eff_min = (minimum or "").strip() or FIRMWARE_MIN
    current = parse_firmware(version)
    required = parse_firmware(eff_min)
    return current is not None and required is not None and current >= required


def keys_for_profile(profile_id=None):
    """Return candidate (key, iv) pairs for profile_id (None/empty/'auto' -> all)."""
    pid = (profile_id or "").strip()
    if not pid or pid.lower() == "auto":
        seen = set()
        out = []
        for p in default_profiles():
            for kp in p.get("keys") or []:
                if kp not in seen:
                    seen.add(kp)
                    out.append(kp)
        return out
    profile = profile_by_id(pid)
    if profile is None:
        raise ValueError("unknown device profile: %r" % profile_id)
    return list(profile["keys"])


def sha256(data):
    import hashlib
    return hashlib.sha256(data).digest()


def _split(blob):
    if len(blob) < 72:
        raise ValueError("too small")
    outer = struct.unpack(">15I", blob[:60])
    if outer[0] != MAGIC or outer[1] != 4:
        raise ValueError("not a raw Type-4 container")
    plain_size, cipher_size, more = struct.unpack(">3I", blob[60:72])
    if more != 0 or cipher_size % 16:
        raise ValueError("unexpected segment layout")
    if len(blob) != 72 + cipher_size:
        raise ValueError("truncated container")
    return plain_size, cipher_size, blob[72:]


def _decompress(plain):
    if len(plain) < 60:
        raise ValueError("truncated inner header")
    header = struct.unpack(">15I", plain[:60])
    if header[0] != MAGIC or header[1] != 0:
        raise ValueError("bad inner header")
    if zlib.crc32(plain[:24]) & 0xFFFFFFFF != header[6]:
        raise ValueError("inner header crc mismatch")
    xml_size, chunk = header[2], header[4]
    if xml_size > MAX_XML:
        raise ValueError("declared xml size exceeds the 16 MiB ceiling")
    if not (0 < chunk <= MAX_XML):
        raise ValueError("bad chunk length")
    position, crc, parts, total = 60, 0, [], 0
    frames = []
    while True:
        if position + 12 > len(plain):
            raise ValueError("truncated chunk header")
        size, comp_size, following = struct.unpack(">3I", plain[position:position + 12])
        position += 12
        if not (0 < size <= chunk):
            raise ValueError("bad chunk length")
        if comp_size > len(plain) - position:
            raise ValueError("truncated chunk payload")
        comp = plain[position:position + comp_size]
        position += comp_size
        dec = zlib.decompressobj()
        data = dec.decompress(comp, min(size + 1, MAX_XML - total + 1))
        if not dec.eof or dec.unused_data or len(data) != size:
            raise ValueError("bad zlib stream")
        total += len(data)
        if total > MAX_XML:
            raise ValueError("decompressed xml exceeds the 16 MiB ceiling")
        parts.append(data)
        frames.append((size, comp))
        crc = zlib.crc32(comp, crc)
        if following == 0:
            break
    if position != len(plain):
        raise ValueError("trailing bytes in container")
    xml = b"".join(parts)
    if len(xml) != xml_size:
        raise ValueError("xml size mismatch")
    if total != xml_size:
        raise ValueError("decompressed size mismatch")
    if crc & 0xFFFFFFFF != header[5]:
        raise ValueError("payload crc mismatch")
    return xml, chunk, frames


def _decode_frames(blob, key_str, iv_str):
    plain_size, cipher_size, cipher = _split(blob)
    if plain_size > cipher_size:
        raise ValueError("plain size exceeds container length")
    plain = cbc_decrypt(sha256(key_str.encode()), sha256(iv_str.encode())[:16], cipher)[:plain_size]
    xml, chunk, frames = _decompress(plain)
    return xml, chunk, plain_size, frames


def decode(blob, key_str, iv_str):
    xml, chunk, plain_size, _ = _decode_frames(blob, key_str, iv_str)
    return xml, chunk, plain_size


def first_block_ok(blob, key_str, iv_str):
    """Cheap key test: decrypt only the first 16 bytes and look for the inner magic."""
    _, _, cipher = _split(blob)
    plain = cbc_decrypt(sha256(key_str.encode()), sha256(iv_str.encode())[:16], cipher[:16])
    return plain[:4] == b"\x01\x02\x03\x04" and plain[4:8] == b"\x00\x00\x00\x00"


def discover_key(blob, profile_id=None):
    for key_str, iv_str in keys_for_profile(profile_id):
        if first_block_ok(blob, key_str, iv_str):
            return key_str, iv_str
    raise ValueError("no candidate key matched; add the model key to DEVICE_PROFILES")


def encode(xml, key_str, iv_str, chunk_size):
    frames = []
    for offset in range(0, len(xml), chunk_size):
        raw = xml[offset:offset + chunk_size]
        frames.append((len(raw), zlib.compress(raw, 9)))
    return _pack_frames(frames, key_str, iv_str, chunk_size)


def _pack_frames(frames, key_str, iv_str, chunk_size):
    blocks, crc, cumulative, xml_size = [], 0, 60, 0
    for index, (size, comp) in enumerate(frames):
        xml_size += size
        following = index + 1 < len(frames)
        if following:
            cumulative += len(comp) + 12
        blocks.append(struct.pack(">3I", size, len(comp), cumulative if following else 0) + comp)
        crc = zlib.crc32(comp, crc)
    header = struct.pack(">6I", MAGIC, 0, xml_size, cumulative, chunk_size, crc & 0xFFFFFFFF)
    plain = header + struct.pack(">I", zlib.crc32(header) & 0xFFFFFFFF) + bytes(32) + b"".join(blocks)
    # ZTE stock cspd Type-4 encoder always appends 1..16 zero bytes (including
    # a full 16-byte zero block when len(plain) % 16 == 0).
    padded = plain + bytes(16 - (len(plain) % 16))
    cipher = cbc_encrypt(sha256(key_str.encode()), sha256(iv_str.encode())[:16], padded)
    blob = struct.pack(">15I", MAGIC, 4, *([0] * 13))
    blob += struct.pack(">3I", len(plain), len(cipher), 0) + cipher
    return blob


def _support_tier(profile):
    if not profile:
        return ""
    if profile.get("lite_platform"):
        return "lite_beta"
    if profile.get("no_plugin_platform"):
        return "tier1_config"
    return "full"


def _autostart_mode(profile):
    if not profile:
        return ""
    explicit = (profile.get("autostart_mode") or "").strip().lower()
    if explicit:
        return explicit
    if profile.get("qd_boot_platform"):
        return "qduu"
    if profile.get("lite_platform"):
        return "owdpts"
    return "plugininfo"


def roundtrip_report(blob, profile_id=None):
    key_str, iv_str = discover_key(blob, profile_id=profile_id)
    xml, chunk, plain_size, frames = _decode_frames(blob, key_str, iv_str)
    hint = profile_hint_from_xml(xml, key_str)
    pid = (profile_id or "").strip()
    if pid and pid.lower() != "auto":
        matched = profile_by_id(pid)
        if not profile_accepts_key(matched, key_str):
            raise ValueError(f"profile {pid} does not accept the container key")
        if hint and hint["id"] != matched["id"]:
            raise ValueError(f"profile conflict: requested {pid}, DevInfo identifies {hint['id']}")
    else:
        matched = hint or profile_by_key(key_str)
    # Match Go's RoundTripVerify. Different zlib implementations can emit
    # different valid streams. Reuse only fully inflated and CRC-checked frames,
    # rebuilding their offsets, headers, checksums, padding and outer container.
    rebuilt = _pack_frames(frames, key_str, iv_str, chunk)
    qd_boot = bool(matched and matched.get("qd_boot_platform"))
    return {
        "profile_id": matched["id"] if matched else "",
        "support_tier": _support_tier(matched),
        "no_plugin_platform": bool(matched and matched.get("no_plugin_platform")),
        "lite_platform": bool(matched and matched.get("lite_platform")),
        "qd_boot_platform": qd_boot,
        "autostart_mode": _autostart_mode(matched),
        "key": key_str,
        "iv": iv_str,
        "xml_size": len(xml),
        "chunk_size": chunk,
        "plain_size": plain_size,
        "byte_identical": rebuilt == blob,
        "rebuilt_size": len(rebuilt),
    }, xml


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Decode and round-trip verify a ZTE Type-4 config.bin container."
    )
    parser.add_argument(
        "path",
        nargs="?",
        help="Path to config.bin to decode and verify.",
    )
    parser.add_argument(
        "--profile",
        default="auto",
        help="Device profile ID (default: auto, see --list-profiles).",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="List registered device profiles and exit.",
    )
    args = parser.parse_args(argv)
    if args.list_profiles:
        for p in default_profiles():
            support_tier = _support_tier(p)
            print(
                "%s\t%s\t%s\t%s\t%s"
                % (p["id"], p["board_type"], p["firmware_min"], p["model"], support_tier)
            )
        return 0
    if not args.path:
        parser.error("the following arguments are required: path")
    with open(args.path, "rb") as fh:
        blob = fh.read()
    try:
        report, xml = roundtrip_report(blob, profile_id=args.profile)
    except ValueError as exc:
        parser.error(str(exc))
    for k, v in report.items():
        print("%-14s %s" % (k + ":", v))
    out = args.path + ".xml"
    with open(out, "wb") as fh:
        fh.write(xml)
    print("xml written:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
