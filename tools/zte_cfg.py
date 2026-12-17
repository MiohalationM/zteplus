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
import struct
import sys
import zlib

from aes_pure import cbc_decrypt, cbc_encrypt

MAGIC = 0x01020304
LIMIT = 8 * 1024 * 1024
# An independent absolute ceiling for decompressed XML.  Header size fields are
# attacker-controlled in a restored backup, so they are never trusted alone.
MAX_XML = 16 * 1024 * 1024

# Public model-wide constants (upstream mkst/zte-config-utility, examples/auto.py).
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


def discover_key(blob):
    for key_str, iv_str in KEY_CANDIDATES:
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


def roundtrip_report(blob):
    key_str, iv_str = discover_key(blob)
    xml, chunk, plain_size = decode(blob, key_str, iv_str)
    rebuilt = encode(xml, key_str, iv_str, chunk)
    return {
        "key": key_str,
        "iv": iv_str,
        "xml_size": len(xml),
        "chunk_size": chunk,
        "plain_size": plain_size,
        "byte_identical": rebuilt == blob,
        "rebuilt_size": len(rebuilt),
    }, xml


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, "rb") as fh:
        blob = fh.read()
    report, xml = roundtrip_report(blob)
    for k, v in report.items():
        print("%-14s %s" % (k + ":", v))
    out = path + ".xml"
    with open(out, "wb") as fh:
        fh.write(xml)
    print("xml written:", out)
