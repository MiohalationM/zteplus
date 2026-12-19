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
# and real-hardware verification on ZXSLC SR7100 / SR7410).
# These are format constants, not device credentials.
KEY_CANDIDATES = [
    ("SR7110Key80718010", "SR7110Iv80718010"),
    ("SR7110Key80748010", "SR7110Iv80748010"),
    ("SR7100Key80718010", "SR7100Iv80718010"),
    ("SR7100Key80748010", "SR7100Iv80748010"),
    ("SR7115Key80718010", "SR7115Iv80718010"),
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
        "keys": list(KEY_CANDIDATES),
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
]

_FIRMWARE_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$")


def default_profiles():
    """Return shallow copies of all built-in device profiles (be5100 first)."""
    out = []
    for p in DEVICE_PROFILES:
        cp = dict(p)
        cp["keys"] = list(p["keys"])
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
    """Match a registered profile from /proc/capability/boardtype or Web model."""
    board_upper = (board_type or "").strip().upper()
    model_upper = (model or "").strip().upper()
    profiles = default_profiles()
    if board_upper:
        for p in profiles:
            bt = (p.get("board_type") or "").strip().upper()
            if bt and bt in board_upper:
                return p
    if model_upper:
        for p in profiles:
            bt = (p.get("board_type") or "").strip().upper()
            if bt and bt in model_upper:
                return p
        for p in profiles:
            for tok in (p.get("model") or "").split("/"):
                tok_upper = tok.strip().upper()
                if tok_upper and tok_upper in model_upper:
                    return p
    return None


def profile_by_key(key_str):
    """Map a discovered Type-4 container key string back to its owning profile.

    Checks each profile's primary key (keys[0]) and exact board_type prefix
    before secondary fallback keys so SR7410Key80748010 maps to sr7410 (never
    shadowed by be5100's catch-all list) and unknown cross-family keys such as
    SR7420Key80748010 return None.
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
        if bt and want_upper.startswith(bt):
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
    nums = [int(m.group(i)) for i in (1, 2, 3, 4)]
    letter = ord(m.group(5).upper()[0]) if m.group(5) else 0
    build = int(m.group(6)) if m.group(6) else 0
    patch = int(m.group(7))
    return tuple(nums + [letter, build, patch])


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
    return compare_firmware(version, eff_min) >= 0


def keys_for_profile(profile_id=None):
    """Return candidate (key, iv) pairs for profile_id (None/empty/'auto' -> all)."""
    pid = (profile_id or "").strip()
    if not pid or pid.lower() == "auto":
        return list(KEY_CANDIDATES)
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


def _decompress(plain, chunk_size=None):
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
    return xml, chunk


def decode(blob, key_str, iv_str):
    plain_size, _, cipher = _split(blob)
    plain = cbc_decrypt(sha256(key_str.encode()), sha256(iv_str.encode())[:16], cipher)[:plain_size]
    xml, chunk = _decompress(plain)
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
    raise ValueError("no candidate key matched; add the model key to KEY_CANDIDATES")


def encode(xml, key_str, iv_str, chunk_size):
    blocks, crc, cumulative = [], 0, 60
    for offset in range(0, len(xml), chunk_size):
        raw = xml[offset:offset + chunk_size]
        comp = zlib.compress(raw, 9)
        following = offset + len(raw) < len(xml)
        if following:
            cumulative += len(comp) + 12
        blocks.append(struct.pack(">3I", len(raw), len(comp), cumulative if following else 0) + comp)
        crc = zlib.crc32(comp, crc)
    header = struct.pack(">6I", MAGIC, 0, len(xml), cumulative, chunk_size, crc & 0xFFFFFFFF)
    plain = header + struct.pack(">I", zlib.crc32(header) & 0xFFFFFFFF) + bytes(32) + b"".join(blocks)
    padded = plain + bytes((-len(plain)) % 16)
    cipher = cbc_encrypt(sha256(key_str.encode()), sha256(iv_str.encode())[:16], padded)
    blob = struct.pack(">15I", MAGIC, 4, *([0] * 13))
    blob += struct.pack(">3I", len(plain), len(cipher), 0) + cipher
    return blob


def roundtrip_report(blob, profile_id=None):
    key_str, iv_str = discover_key(blob, profile_id=profile_id)
    xml, chunk, plain_size = decode(blob, key_str, iv_str)
    rebuilt = encode(xml, key_str, iv_str, chunk)
    pid = (profile_id or "").strip()
    if pid and pid.lower() != "auto":
        matched = profile_by_id(pid)
    else:
        matched = profile_by_key(key_str)
    return {
        "profile_id": matched["id"] if matched else "",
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
        help="Device profile ID (auto, be5100, sr7410; default: auto).",
    )
    parser.add_argument(
        "--list-profiles",
        action="store_true",
        help="List registered device profiles and exit.",
    )
    args = parser.parse_args(argv)
    if args.list_profiles:
        for p in default_profiles():
            print(
                "%s\t%s\t%s\t%s"
                % (p["id"], p["board_type"], p["firmware_min"], p["model"])
            )
        return 0
    if not args.path:
        parser.error("the following arguments are required: path")
    with open(args.path, "rb") as fh:
        blob = fh.read()
    report, xml = roundtrip_report(blob, profile_id=args.profile)
    for k, v in report.items():
        print("%-14s %s" % (k + ":", v))
    out = args.path + ".xml"
    with open(out, "wb") as fh:
        fh.write(xml)
    print("xml written:", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
