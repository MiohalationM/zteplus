#!/usr/bin/env python3
"""`.cpk` plugin packager, signer, verifier and inspector for zteplus.

This is the PC-side companion of the on-device plugin engine in
`src/zteplus/internal/plugins`.  Every rule here is a deliberate mirror of the
Go implementation so a package produced by this tool is byte-compatible with:

  * `plugins.ParseArchive`      — tar.gz layout, member names, size limits
  * `plugins.Manifest.Validate` — manifest.json rules
  * `plugins.ParseUISchema`     — ui-schema.json rules
  * `plugins.InspectELF` / `StaticAArch64` — ELF64 + AArch64 + 0 PT_INTERP
  * `plugins.CanonicalSigningPayload` — exact Ed25519 message

Usage
-----
    python tools/cpk_pack.py keygen --out-priv keys/cpk_ed25519 --out-pub keys/cpk_ed25519.b64
    python tools/cpk_pack.py pack --manifest plugins/vpn-wireguard/manifest.json \
        --ui-schema plugins/vpn-wireguard/ui-schema.json \
        --binary build/wireguard --out dist/vpn-wireguard-1.0.0.cpk \
        --sign-key keys/cpk_ed25519
    python tools/cpk_pack.py verify dist/vpn-wireguard-1.0.0.cpk \
        --pub-key keys/cpk_ed25519.b64 --require-signature
    python tools/cpk_pack.py inspect dist/vpn-wireguard-1.0.0.cpk --json

Zero third-party dependencies: Ed25519 is provided by the local
`tools/ed25519_pure.py` (RFC 8032), so a stock `python -3.13` can sign packages.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import gzip
import hashlib
import io
import json
import lzma
import os
import posixpath
import re
import stat
import struct
import sys
import tarfile
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import ed25519_pure  # noqa: E402

# ---------------------------------------------------------------------------
# Fixed .cpk specification constants (keep in sync with internal/plugins)
# ---------------------------------------------------------------------------
FILE_MANIFEST = "manifest.json"
FILE_UI_SCHEMA = "ui-schema.json"
FILE_PAYLOAD = "payload.xz"
FILE_SIGNATURE = "signature.sig"

MEMBER_ORDER = (FILE_MANIFEST, FILE_UI_SCHEMA, FILE_PAYLOAD, FILE_SIGNATURE)

MAX_MANIFEST = 64 << 10
MAX_UI_SCHEMA = 128 << 10
MAX_PAYLOAD = 16 << 20
MAX_SIGNATURE = 4 << 10
MAX_ARCHIVE = 20 << 20
MAX_CPK_GZ = 16 << 20
MAX_BINARY = 32 << 20  # plugins.maxBinarySize (decompression ceiling)

ELF_MAGIC = b"\x7fELF"
EM_AARCH64 = 183
PT_INTERP = 3
ET_EXEC = 2
ET_DYN = 3

XZ_DICT_SIZE = 4 * 1024 * 1024  # ROM BusyBox xzcat + 4B8 memory budget
XZ_FILTERS = [
    {"id": lzma.FILTER_LZMA2, "preset": 9 | lzma.PRESET_EXTREME, "dict_size": XZ_DICT_SIZE}
]

# Deterministic archive metadata (reproducible builds).
ARCHIVE_MTIME = 0
ARCHIVE_MODE = 0o644
ARCHIVE_UID = 0
ARCHIVE_GID = 0

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")
CAP_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
FIELD_KEY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
FIRMWARE_RE = re.compile(r"^[vV]?(\d+)\.(\d+)\.(\d+)\.(\d+)([A-Za-z]*)(\d*)\.(\d+)$")
HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")

FIELD_TYPES = ("text", "password", "multiline", "number", "boolean", "select")

SIGNING_PREFIX = b"cpk-v1\n"


class CPKError(Exception):
    """A .cpk validation failure with a human-readable message."""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def human_bytes(n: int) -> str:
    if n < 1024:
        return "%d B" % n
    if n < 1024 * 1024:
        return "%.1f KiB" % (n / 1024.0)
    return "%.2f MiB" % (n / (1024.0 * 1024.0))


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ---------------------------------------------------------------------------
# ELF inspection (mirror of plugins.InspectELF + plugins.StaticAArch64)
# ---------------------------------------------------------------------------
class ELFInfo:
    __slots__ = ("elf_class", "data", "elf_type", "machine", "interp_count", "size")

    def __init__(self, elf_class=0, data=0, elf_type=0, machine=0, interp_count=0, size=0):
        self.elf_class = elf_class
        self.data = data
        self.elf_type = elf_type
        self.machine = machine
        self.interp_count = interp_count
        self.size = size

    def as_dict(self) -> dict:
        return {
            "class": "ELF64" if self.elf_class == 2 else "ELF%d" % self.elf_class,
            "endianness": "little" if self.data == 1 else "big",
            "type": {ET_EXEC: "EXEC", ET_DYN: "DYN"}.get(self.elf_type, str(self.elf_type)),
            "machine": self.machine,
            "arch": "aarch64" if self.machine == EM_AARCH64 else "other",
            "interp_count": self.interp_count,
            "size": self.size,
        }


def inspect_elf(data: bytes) -> ELFInfo:
    """Validate an ELF64 little-endian AArch64 image and count PT_INTERP."""
    info = ELFInfo(size=len(data))
    if len(data) < 64:
        raise CPKError("payload is too small to be an ELF64 header")
    if data[0:4] != ELF_MAGIC:
        raise CPKError("payload is not an ELF file (bad magic)")
    info.elf_class = data[4]
    info.data = data[5]
    if info.elf_class != 2:
        raise CPKError("payload is not ELF64 (class %d)" % info.elf_class)
    if info.data != 1:
        raise CPKError("payload is not little-endian (EI_DATA=%d)" % info.data)
    info.elf_type = struct.unpack_from("<H", data, 16)[0]
    info.machine = struct.unpack_from("<H", data, 18)[0]
    if info.elf_type not in (ET_EXEC, ET_DYN):
        raise CPKError("ELF type %d is not executable (need ET_EXEC or ET_DYN)" % info.elf_type)
    if info.machine != EM_AARCH64:
        raise CPKError("ELF machine %d is not AArch64 (%d)" % (info.machine, EM_AARCH64))
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize = struct.unpack_from("<H", data, 54)[0]
    phnum = struct.unpack_from("<H", data, 56)[0]
    if phnum == 0 or phentsize < 56:
        raise CPKError("ELF has no program headers")
    if phoff > len(data) or phnum * phentsize > len(data) - phoff:
        raise CPKError("ELF program header table is out of range")
    for i in range(phnum):
        offset = phoff + i * phentsize
        if struct.unpack_from("<I", data, offset)[0] == PT_INTERP:
            info.interp_count += 1
    return info


def require_static_aarch64(info: ELFInfo) -> None:
    """The architecture gate: pure static AArch64 (no dynamic loader)."""
    if info.elf_class != 2 or info.machine != EM_AARCH64:
        raise CPKError("gate arch: not an aarch64 ELF64")
    if info.interp_count != 0:
        raise CPKError(
            "gate arch: PT_INTERP present (%d) — dynamic binaries are forbidden; "
            "rebuild with -static / musl static linking" % info.interp_count
        )


# ---------------------------------------------------------------------------
# manifest.json validation (mirror of plugins.Manifest.Validate)
# ---------------------------------------------------------------------------
def _expect(cond: bool, message: str) -> None:
    if not cond:
        raise CPKError(message)


def _validate_entry(entry) -> None:
    _expect(isinstance(entry, str), "manifest: entry must be a string")
    _expect(entry != "" and len(entry) <= 64, "manifest: entry is required (max 64)")
    _expect(
        posixpath.basename(entry) == entry and "/" not in entry and "\\" not in entry
        and entry not in (".", ".."),
        "manifest: entry must be a plain file name",
    )


def validate_manifest(doc, *, strict: bool = True) -> dict:
    """Validate a decoded manifest.json document.

    ``strict`` enables the extra .cpk-spec rules enforced by `pack`
    (`arch == "aarch64"` and a canonical `firmware_min`).  `verify` uses the
    looser Go-compatible set so it never rejects a package the device accepts.
    """
    _expect(isinstance(doc, dict), "manifest: top-level JSON must be an object")

    mid = doc.get("id")
    _expect(isinstance(mid, str) and ID_RE.match(mid) is not None,
            "manifest: id must match ^[a-z0-9][a-z0-9-]{1,31}$")

    name = doc.get("name")
    _expect(isinstance(name, str) and name.strip() != "" and len(name) <= 64,
            "manifest: name is required (max 64)")

    version = doc.get("version")
    _expect(isinstance(version, str) and VERSION_RE.match(version) is not None,
            "manifest: version must match ^[0-9A-Za-z][0-9A-Za-z._+-]{0,31}$")

    fw = doc.get("firmware_min")
    _expect(isinstance(fw, str) and fw.strip() != "", "manifest: firmware_min is required")
    if strict:
        _expect(FIRMWARE_RE.match(fw.strip()) is not None,
                'manifest: firmware_min must look like "V1.0.0.4B8.8000"')

    arch = doc.get("arch")
    _expect(isinstance(arch, str), "manifest: arch must be a string")
    if strict:
        _expect(arch == "aarch64", 'manifest: arch must be "aarch64", got %r' % (arch,))
    else:
        _expect(arch in ("aarch64", "arm64"), 'manifest: arch must be aarch64, got %r' % (arch,))

    memory = doc.get("memory_mb")
    _expect(_is_int(memory), "manifest: memory_mb must be an integer")
    _expect(0 <= memory <= 4096, "manifest: memory_mb out of range (0..4096)")

    min_ram = doc.get("min_ram_mb")
    if min_ram is not None:
        _expect(_is_int(min_ram), "manifest: min_ram_mb must be an integer")
        _expect(0 <= min_ram <= 16384, "manifest: min_ram_mb out of range (0..16384)")

    req_caps = doc.get("requires_capabilities")
    if req_caps is not None:
        _expect(isinstance(req_caps, list) and all(isinstance(c, str) for c in req_caps),
                "manifest: requires_capabilities must be an array of strings")
        _expect(len(req_caps) <= 16, "manifest: too many requires_capabilities entries (max 16)")
        for cap in req_caps:
            _expect(CAP_RE.fullmatch(cap) is not None,
                    "manifest: invalid capability token %r" % (cap,))

    _validate_entry(doc.get("entry"))

    digest = doc.get("binary_sha256")
    _expect(isinstance(digest, str), "manifest: binary_sha256 must be a string")
    _expect(len(digest) == 64, "manifest: binary_sha256 must be a 64-character hex SHA-256")
    _expect(HEX64_RE.match(digest) is not None, "manifest: binary_sha256 is not hex")

    for key in ("description", "author", "license"):
        if key in doc and doc[key] is not None:
            _expect(isinstance(doc[key], str), "manifest: %s must be a string" % key)

    autostart = doc.get("autostart", False)
    _expect(isinstance(autostart, bool), "manifest: autostart must be a boolean")

    args = doc.get("args", [])
    _expect(isinstance(args, list) and all(isinstance(a, str) for a in args),
            "manifest: args must be an array of strings")

    for key in ("conflicts", "requires", "provides"):
        value = doc.get(key, [])
        _expect(isinstance(value, list) and all(isinstance(v, str) for v in value),
                "manifest: %s must be an array of strings" % key)

    for token in doc.get("provides", []):
        _expect(token != "" and len(token) <= 32, "manifest: invalid provides token %r" % token)

    ports = doc.get("ports", [])
    _expect(isinstance(ports, list), "manifest: ports must be an array")
    seen = set()
    for spec in ports:
        _expect(isinstance(spec, dict), "manifest: each port entry must be an object")
        port = spec.get("port")
        _expect(_is_int(port), "manifest: port.port must be an integer")
        _expect(1 <= port <= 65535, "manifest: invalid port %d" % port)
        proto = spec.get("proto")
        _expect(proto in ("tcp", "udp"), "manifest: invalid port proto %r" % (proto,))
        if "purpose" in spec and spec["purpose"] is not None:
            _expect(isinstance(spec["purpose"], str), "manifest: port.purpose must be a string")
        key = "%s/%d" % (proto, port)
        _expect(key not in seen, "manifest: duplicate port %s" % key)
        seen.add(key)

    defaults = doc.get("config_defaults")
    if defaults is not None:
        _expect(isinstance(defaults, dict), "manifest: config_defaults must be an object")

    return doc


def dump_manifest(doc: dict) -> bytes:
    """Serialise a manifest deterministically (2-space indent, trailing LF)."""
    text = json.dumps(doc, indent=2, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# ui-schema.json validation (mirror of plugins.ParseUISchema)
# ---------------------------------------------------------------------------
def _validate_field_value(field: dict, value, *, where: str) -> None:
    ftype = field.get("type")
    key = field.get("key")
    if ftype == "boolean":
        _expect(isinstance(value, bool), "ui-schema: field %r %s: expected boolean" % (key, where))
        return
    if ftype == "number":
        _expect(_is_number(value), "ui-schema: field %r %s: expected number" % (key, where))
        low, high = field.get("min"), field.get("max")
        if low is not None:
            _expect(value >= low, "ui-schema: field %r %s: must be >= %s" % (key, where, low))
        if high is not None:
            _expect(value <= high, "ui-schema: field %r %s: must be <= %s" % (key, where, high))
        return
    if ftype == "select":
        _expect(isinstance(value, str), "ui-schema: field %r %s: expected string" % (key, where))
        values = [o.get("value") for o in field.get("options", [])]
        _expect(value in values,
                "ui-schema: field %r %s: value %r not in options" % (key, where, value))
        return
    _expect(isinstance(value, str), "ui-schema: field %r %s: expected string" % (key, where))
    max_length = field.get("max_length") or 0
    if max_length and len(value) > max_length:
        _expect(False, "ui-schema: field %r %s: exceeds max_length %d" % (key, where, max_length))
    pattern = field.get("pattern")
    if pattern:
        try:
            compiled = re.compile(pattern)
        except re.error as exc:
            raise CPKError("ui-schema: field %r pattern: %s" % (key, exc)) from None
        _expect(compiled.search(value) is not None,
                "ui-schema: field %r %s: does not match pattern" % (key, where))
    if ftype == "password" and field.get("required") and value == "":
        _expect(False, "ui-schema: field %r %s: must not be empty" % (key, where))


def validate_ui_schema(doc) -> dict:
    """Validate a decoded ui-schema.json document."""
    _expect(isinstance(doc, dict), "ui-schema: top-level JSON must be an object")
    version = doc.get("version")
    _expect(_is_int(version) and version == 1,
            "ui-schema: version must be 1, got %r" % (version,))

    fields = doc.get("fields", [])
    sections = doc.get("sections", [])
    _expect(isinstance(fields, list), "ui-schema: fields must be an array")
    _expect(isinstance(sections, list), "ui-schema: sections must be an array")
    _expect(bool(fields) or bool(sections), "ui-schema: declares no fields")

    seen: set[str] = set()

    def check_field(field) -> None:
        _expect(isinstance(field, dict), "ui-schema: each field must be an object")
        key = field.get("key")
        _expect(isinstance(key, str) and FIELD_KEY_RE.match(key) is not None,
                "ui-schema: invalid field key %r" % (key,))
        _expect(key not in seen, "ui-schema: duplicate field key %r" % key)
        seen.add(key)
        label = field.get("label")
        _expect(isinstance(label, str) and label != "",
                "ui-schema: field %r needs a label" % key)
        ftype = field.get("type")
        _expect(ftype in FIELD_TYPES,
                "ui-schema: field %r has unsupported type %r" % (key, ftype))
        options = field.get("options", [])
        if ftype == "select":
            _expect(isinstance(options, list) and bool(options),
                    "ui-schema: select %r needs options" % key)
            values = []
            for option in options:
                _expect(isinstance(option, dict), "ui-schema: select %r option must be an object" % key)
                _expect(isinstance(option.get("value"), str),
                        "ui-schema: select %r option.value must be a string" % key)
                _expect(isinstance(option.get("label"), str),
                        "ui-schema: select %r option.label must be a string" % key)
                _expect(option["value"] not in values,
                        "ui-schema: select %r duplicate option %r" % (key, option["value"]))
                values.append(option["value"])
        low, high = field.get("min"), field.get("max")
        for bound in (low, high):
            _expect(bound is None or _is_number(bound),
                    "ui-schema: field %r min/max must be numbers" % key)
        if low is not None and high is not None:
            _expect(low <= high, "ui-schema: field %r min > max" % key)
        pattern = field.get("pattern")
        if pattern is not None:
            _expect(isinstance(pattern, str), "ui-schema: field %r pattern must be a string" % key)
            if pattern:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    raise CPKError("ui-schema: field %r pattern: %s" % (key, exc)) from None
        max_length = field.get("max_length", 0)
        _expect(_is_int(max_length) and 0 <= max_length <= 65536,
                "ui-schema: field %r max_length out of range (0..65536)" % key)
        if "default" in field and field["default"] is not None:
            _validate_field_value(field, field["default"], where="default")

    for field in fields:
        check_field(field)
    for section in sections:
        _expect(isinstance(section, dict), "ui-schema: each section must be an object")
        sid, stitle = section.get("id"), section.get("title")
        _expect(isinstance(sid, str) and sid != "", "ui-schema: section id required")
        _expect(isinstance(stitle, str) and stitle != "", "ui-schema: section title required")
        sfields = section.get("fields")
        _expect(isinstance(sfields, list) and bool(sfields),
                "ui-schema: section %r has no fields" % sid)
        for field in sfields:
            check_field(field)
    _expect(len(seen) <= 100, "ui-schema: too many fields (%d > 100)" % len(seen))
    return doc


def dump_ui_schema(doc: dict) -> bytes:
    text = json.dumps(doc, indent=2, ensure_ascii=False)
    return (text + "\n").encode("utf-8")


# ---------------------------------------------------------------------------
# Signing payload (mirror of plugins.CanonicalSigningPayload)
# ---------------------------------------------------------------------------
def canonical_signing_payload(manifest: bytes, ui_schema: bytes, payload: bytes) -> bytes:
    """`"cpk-v1\\n" + sha256(manifest) + "\\n" + sha256(ui) + "\\n" + sha256(payload) + "\\n"`."""
    return (
        SIGNING_PREFIX
        + sha256_hex(manifest).encode("ascii") + b"\n"
        + sha256_hex(ui_schema).encode("ascii") + b"\n"
        + sha256_hex(payload).encode("ascii") + b"\n"
    )


# ---------------------------------------------------------------------------
# xz payload codec (FORMAT_XZ / CRC32 / LZMA2 dict=4 MiB, matching BusyBox xzcat)
# ---------------------------------------------------------------------------
def compress_payload(data: bytes) -> bytes:
    return lzma.compress(
        data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC32, filters=XZ_FILTERS
    )


def decompress_payload(data: bytes, *, limit: int = MAX_BINARY) -> bytes:
    dec = lzma.LZMADecompressor(
        format=lzma.FORMAT_XZ, memlimit=64 * 1024 * 1024
    )
    try:
        out = dec.decompress(data, max_length=limit + 1)
    except lzma.LZMAError as exc:
        raise CPKError("payload.xz is not a valid xz stream: %s" % exc) from None
    if len(out) > limit:
        raise CPKError("payload.xz expands beyond the %d-byte limit" % limit)
    if not dec.eof:
        raise CPKError("payload.xz is truncated")
    return out


# ---------------------------------------------------------------------------
# Archive build / read
# ---------------------------------------------------------------------------
def _clean_member_name(name: str) -> str:
    """Mirror `path.Clean(strings.TrimPrefix(hdr.Name, "./"))`."""
    if name.startswith("./"):
        name = name[2:]
    cleaned = posixpath.normpath(name) if name else "."
    return cleaned


def build_archive(members: dict[str, bytes]) -> bytes:
    """Build a deterministic gzip-compressed tar with top-level regular files.

    Known members are emitted in `MEMBER_ORDER`; any extra key is emitted after
    them in sorted order.  The packer never passes extras (that would produce a
    package the device rejects), but the tamper tests rely on this to build
    hostile archives on purpose.
    """
    order = [name for name in MEMBER_ORDER if name in members]
    order += sorted(name for name in members if name not in MEMBER_ORDER)
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in order:
            data = members[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = ARCHIVE_MTIME
            info.mode = ARCHIVE_MODE
            info.uid = ARCHIVE_UID
            info.gid = ARCHIVE_GID
            info.uname = ""
            info.gname = ""
            info.type = tarfile.REGTYPE
            tar.addfile(info, io.BytesIO(data))
    gz = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz, compresslevel=9, mtime=0) as stream:
        stream.write(raw.getvalue())
    return gz.getvalue()


class ArchiveContents:
    """Decoded .cpk members plus the parsed manifest / schema."""

    __slots__ = ("manifest_raw", "ui_raw", "payload", "signature", "manifest", "ui_schema",
                 "sha256", "size", "warnings")

    def __init__(self):
        self.manifest_raw = b""
        self.ui_raw = b""
        self.payload = b""
        self.signature = b""
        self.manifest = {}
        self.ui_schema = {}
        self.sha256 = ""
        self.size = 0
        self.warnings = []


def read_archive(path: str, *, strict_names: bool = True) -> ArchiveContents:
    """Parse and structurally validate a .cpk (mirror of plugins.ParseArchive)."""
    try:
        st = os.stat(path)
    except OSError as exc:
        raise CPKError("cannot read %s: %s" % (path, exc)) from None
    if not stat.S_ISREG(st.st_mode):
        raise CPKError("%s is not a regular file" % path)
    if st.st_size > MAX_CPK_GZ:
        raise CPKError(".cpk is %d bytes, limit %d" % (st.st_size, MAX_CPK_GZ))

    with open(path, "rb") as fh:
        blob = fh.read()
    out = ArchiveContents()
    out.sha256 = sha256_hex(blob)

    try:
        gz = gzip.GzipFile(fileobj=io.BytesIO(blob), mode="rb")
        tar = tarfile.open(fileobj=gz, mode="r:")
    except (OSError, tarfile.TarError) as exc:
        raise CPKError("gzip/tar: %s" % exc) from None

    limits = {
        FILE_MANIFEST: MAX_MANIFEST,
        FILE_UI_SCHEMA: MAX_UI_SCHEMA,
        FILE_PAYLOAD: MAX_PAYLOAD,
        FILE_SIGNATURE: MAX_SIGNATURE,
    }
    seen: dict[str, bytes] = {}
    total = 0
    with tar:
        for member in tar:
            if member.isdir():
                continue
            name = _clean_member_name(member.name)
            if not member.isreg():
                raise CPKError("unsupported archive member type for %r" % name)
            if name.startswith("/") or name.startswith("../") or "/" in name:
                raise CPKError("archive member %r must be a top-level file" % name)
            if name not in limits:
                raise CPKError("unexpected archive member %r" % name)
            if name in seen:
                raise CPKError("duplicate archive member %r" % name)
            if strict_names and member.name != name:
                out.warnings.append("member %r is stored as %r" % (name, member.name))
            total += member.size
            if member.size < 0 or total > MAX_ARCHIVE:
                raise CPKError("archive expands beyond the %d-byte limit" % MAX_ARCHIVE)
            if member.size > limits[name]:
                raise CPKError("%s exceeds %d bytes" % (name, limits[name]))
            handle = tar.extractfile(member)
            seen[name] = handle.read() if handle is not None else b""

    for required in (FILE_MANIFEST, FILE_UI_SCHEMA, FILE_PAYLOAD):
        if required not in seen:
            raise CPKError("missing required member %s" % required)

    out.manifest_raw = seen[FILE_MANIFEST]
    out.ui_raw = seen[FILE_UI_SCHEMA]
    out.payload = seen[FILE_PAYLOAD]
    out.signature = seen.get(FILE_SIGNATURE, b"")
    out.size = sum(len(v) for v in seen.values())

    try:
        manifest = json.loads(out.manifest_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CPKError("manifest.json: %s" % exc) from None
    out.manifest = validate_manifest(manifest, strict=False)

    try:
        ui = json.loads(out.ui_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise CPKError("ui-schema.json: %s" % exc) from None
    out.ui_schema = validate_ui_schema(ui)

    if out.signature and len(out.signature) != ed25519_pure.SIGNATURE_SIZE:
        raise CPKError(
            "signature.sig must be exactly %d bytes, got %d"
            % (ed25519_pure.SIGNATURE_SIZE, len(out.signature))
        )
    return out


# ---------------------------------------------------------------------------
# Key material
# ---------------------------------------------------------------------------
def _seed_from_openssh_pem(text: str) -> bytes:
    lines = [ln.strip() for ln in text.strip().splitlines()]
    if len(lines) < 3 or "BEGIN OPENSSH PRIVATE KEY" not in lines[0]:
        raise CPKError("not an OpenSSH private key")
    body = "".join(ln for ln in lines[1:] if not ln.startswith("-----"))
    try:
        blob = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CPKError("OpenSSH key base64: %s" % exc) from None
    magic = b"openssh-key-v1\x00"
    if not blob.startswith(magic):
        raise CPKError("unsupported OpenSSH key container")
    pos = len(magic)

    def read_string() -> bytes:
        nonlocal pos
        if pos + 4 > len(blob):
            raise CPKError("truncated OpenSSH key")
        size = struct.unpack_from(">I", blob, pos)[0]
        pos += 4
        if pos + size > len(blob):
            raise CPKError("truncated OpenSSH key")
        value = blob[pos:pos + size]
        pos += size
        return value

    cipher = read_string()
    kdf = read_string()
    read_string()  # kdf options
    if cipher != b"none" or kdf != b"none":
        raise CPKError("encrypted OpenSSH keys are not supported (passphrase-less only)")
    if pos + 4 > len(blob):
        raise CPKError("truncated OpenSSH key")
    nkeys = struct.unpack_from(">I", blob, pos)[0]
    pos += 4
    if nkeys != 1:
        raise CPKError("expected exactly one key, found %d" % nkeys)
    read_string()  # public blob
    private = read_string()
    p = 0
    if len(private) < 8:
        raise CPKError("truncated OpenSSH private blob")
    p += 8  # two check integers
    keytype = private[p + 4:p + 4 + struct.unpack_from(">I", private, p)[0]]
    p += 4 + len(keytype)
    if keytype != b"ssh-ed25519":
        raise CPKError("OpenSSH key is %r, expected ssh-ed25519" % keytype)
    pub_len = struct.unpack_from(">I", private, p)[0]
    p += 4 + pub_len
    seed_len = struct.unpack_from(">I", private, p)[0]
    p += 4
    seed = private[p:p + seed_len]
    if len(seed) not in (32, 64):
        raise CPKError("OpenSSH Ed25519 private field has unexpected length %d" % len(seed))
    return seed[:32]


def load_signing_seed(path: str) -> bytes:
    """Load a 32-byte Ed25519 seed from any of the supported key encodings."""
    try:
        with open(path, "rb") as fh:
            blob = fh.read()
    except OSError as exc:
        raise CPKError("cannot read signing key %s: %s" % (path, exc)) from None
    if b"OPENSSH PRIVATE KEY" in blob[:200]:
        try:
            return _seed_from_openssh_pem(blob.decode("ascii", "strict"))
        except UnicodeDecodeError as exc:
            raise CPKError("OpenSSH key is not ASCII: %s" % exc) from None
    if len(blob) == 32:
        return blob
    text = blob.decode("ascii", "ignore").strip()
    compact = re.sub(r"\s+", "", text)
    if HEX64_RE.match(compact):
        return bytes.fromhex(compact)
    if len(compact) in (44, 88, 128) and re.match(r"^[A-Za-z0-9+/=]+$", compact):
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            raw = b""
        if len(raw) in (32, 64):
            return raw[:32]
    if len(blob) == 64:
        # Go-style ed25519.PrivateKey: seed || public key.
        return blob[:32]
    raise CPKError(
        "cannot interpret %s as an Ed25519 private key "
        "(expected raw 32/64 bytes, hex, base64, or an unencrypted OpenSSH key)" % path
    )


def load_public_key(spec: str) -> bytes:
    """Accept raw base64, a base64/`.pub` file, or a raw 32-byte file."""
    raw = None
    if os.path.isfile(spec):
        with open(spec, "rb") as fh:
            blob = fh.read()
        if len(blob) == 32:
            if ed25519_pure.is_low_order_point(blob):
                raise CPKError("public key is a small-order Ed25519 point and is rejected")
            return blob
        text = blob.decode("ascii", "ignore")
    else:
        text = spec
    if not text:
        raise CPKError("empty public key")
    if text.startswith("ssh-ed25519 "):
        parts = text.split()
        if len(parts) < 2:
            raise CPKError("malformed ssh-ed25519 public key line")
        try:
            wire = base64.b64decode(parts[1], validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CPKError("ssh-ed25519 base64: %s" % exc) from None
        if len(wire) < 8:
            raise CPKError("malformed ssh-ed25519 wire blob")
        alg_len = struct.unpack_from(">I", wire, 0)[0]
        if alg_len != len(b"ssh-ed25519") or wire[4:4 + alg_len] != b"ssh-ed25519":
            raise CPKError("ssh-ed25519 wire blob has a wrong algorithm name")
        pos = 4 + alg_len
        if pos + 4 > len(wire):
            raise CPKError("truncated ssh-ed25519 wire blob")
        key_len = struct.unpack_from(">I", wire, pos)[0]
        pos += 4
        if key_len != ed25519_pure.KEY_SIZE or pos + key_len != len(wire):
            raise CPKError(
                "ssh-ed25519 wire blob has key length %d (expected exactly 32 bytes)"
                % key_len
            )
        raw = wire[pos:pos + key_len]
    else:
        compact = re.sub(r"\s+", "", text)
        try:
            raw = base64.b64decode(compact, validate=True)
        except (binascii.Error, ValueError):
            try:
                raw = bytes.fromhex(compact)
            except ValueError:
                raise CPKError("public key is neither base64 nor hex") from None
    if raw is None or len(raw) != ed25519_pure.KEY_SIZE:
        raise CPKError(
            "public key must decode to exactly %d bytes, got %s"
            % (ed25519_pure.KEY_SIZE, "nothing" if raw is None else len(raw))
        )
    if ed25519_pure.is_low_order_point(raw):
        raise CPKError("public key is a small-order Ed25519 point and is rejected")
    return raw


# ---------------------------------------------------------------------------
# pack
# ---------------------------------------------------------------------------
def pack(
    manifest_path: str,
    ui_schema_path: str,
    binary_path: str,
    out_path: str,
    *,
    sign_key: str | None = None,
    skip_elf_check: bool = False,
    update_sha256: bool = False,
    log=None,
) -> dict:
    """Validate inputs, build and (optionally) sign a .cpk.  Returns a report."""
    log = log or (lambda _msg: None)

    try:
        with open(manifest_path, "rb") as fh:
            manifest_raw_in = fh.read()
        manifest = json.loads(manifest_raw_in.decode("utf-8"))
    except OSError as exc:
        raise CPKError("cannot read manifest: %s" % exc) from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise CPKError("manifest.json: %s" % exc) from None
    if len(manifest_raw_in) > MAX_MANIFEST:
        raise CPKError("manifest.json exceeds %d bytes" % MAX_MANIFEST)

    try:
        with open(ui_schema_path, "rb") as fh:
            ui_raw_in = fh.read()
        ui_doc = json.loads(ui_raw_in.decode("utf-8"))
    except OSError as exc:
        raise CPKError("cannot read ui-schema: %s" % exc) from None
    except (UnicodeDecodeError, ValueError) as exc:
        raise CPKError("ui-schema.json: %s" % exc) from None
    if len(ui_raw_in) > MAX_UI_SCHEMA:
        raise CPKError("ui-schema.json exceeds %d bytes" % MAX_UI_SCHEMA)

    try:
        with open(binary_path, "rb") as fh:
            binary = fh.read()
    except OSError as exc:
        raise CPKError("cannot read binary: %s" % exc) from None
    if not binary:
        raise CPKError("binary is empty: %s" % binary_path)
    if len(binary) > MAX_BINARY:
        raise CPKError("binary is %d bytes, above the %d-byte device limit" % (len(binary), MAX_BINARY))

    # --- ELF gate ---------------------------------------------------------
    elf = None
    if skip_elf_check:
        log("WARN: --skip-elf-check set; the device arch gate will reject this package")
    else:
        elf = inspect_elf(binary)
        require_static_aarch64(elf)

    # --- binary_sha256 fill/verify ---------------------------------------
    digest = sha256_hex(binary)
    declared = manifest.get("binary_sha256")
    placeholder = (
        not isinstance(declared, str) or declared.strip() == ""
        or (len(declared) == 64 and set(declared) == {"0"})
    )
    if placeholder:
        manifest["binary_sha256"] = digest
        log("filled manifest binary_sha256 = %s" % digest)
    elif declared.lower() != digest:
        if not update_sha256:
            raise CPKError(
                "binary_sha256 mismatch: manifest declares %s but the binary is %s "
                "(pass --update-sha256 to accept the new binary)" % (declared, digest)
            )
        manifest["binary_sha256"] = digest
        log("updated manifest binary_sha256 = %s" % digest)
    else:
        manifest["binary_sha256"] = digest

    validate_manifest(manifest, strict=True)
    validate_ui_schema(ui_doc)

    manifest_bytes = dump_manifest(manifest)
    ui_bytes = dump_ui_schema(ui_doc)
    if len(manifest_bytes) > MAX_MANIFEST:
        raise CPKError("re-serialised manifest.json exceeds %d bytes" % MAX_MANIFEST)
    if len(ui_bytes) > MAX_UI_SCHEMA:
        raise CPKError("re-serialised ui-schema.json exceeds %d bytes" % MAX_UI_SCHEMA)

    payload = compress_payload(binary)
    if len(payload) > MAX_PAYLOAD:
        raise CPKError("payload.xz is %d bytes, above the %d-byte member limit"
                       % (len(payload), MAX_PAYLOAD))
    if decompress_payload(payload) != binary:
        raise CPKError("internal error: xz round-trip mismatch")

    members = {
        FILE_MANIFEST: manifest_bytes,
        FILE_UI_SCHEMA: ui_bytes,
        FILE_PAYLOAD: payload,
    }

    signature_b64 = ""
    if sign_key:
        seed = load_signing_seed(sign_key)
        message = canonical_signing_payload(manifest_bytes, ui_bytes, payload)
        signature = ed25519_pure.sign(seed, message)
        members[FILE_SIGNATURE] = signature
        signature_b64 = base64.b64encode(signature).decode("ascii")
        log("signed with %s (%s)" % (sign_key, ed25519_pure.public_key(seed).hex()))

    archive = build_archive(members)
    if len(archive) > MAX_CPK_GZ:
        raise CPKError(".cpk would be %d bytes, above the %d-byte device limit"
                       % (len(archive), MAX_CPK_GZ))

    out_dir = os.path.dirname(os.path.abspath(out_path))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    tmp_fd, tmp_path = tempfile.mkstemp(prefix=".cpk-", dir=out_dir or ".")
    try:
        with os.fdopen(tmp_fd, "wb") as fh:
            fh.write(archive)
        os.replace(tmp_path, out_path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise

    # Self-check: the produced file must pass our own verifier.
    verified = read_archive(out_path)
    if verified.manifest["binary_sha256"] != digest:
        raise CPKError("internal error: packed manifest hash mismatch")
    if verified.signature:
        message = canonical_signing_payload(verified.manifest_raw, verified.ui_raw, verified.payload)
        pub = ed25519_pure.public_key(load_signing_seed(sign_key)) if sign_key else None
        if pub and not ed25519_pure.verify(pub, message, verified.signature):
            raise CPKError("internal error: self-signature check failed")

    return {
        "out": out_path,
        "id": manifest["id"],
        "version": manifest["version"],
        "bytes": len(archive),
        "binary_bytes": len(binary),
        "payload_bytes": len(payload),
        "compression_ratio": (len(payload) / len(binary)) if binary else 0.0,
        "binary_sha256": digest,
        "package_sha256": sha256_hex(archive),
        "signed": bool(verified.signature),
        "signature_b64": signature_b64,
        "elf": elf.as_dict() if elf else None,
    }


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------
def verify(
    path: str,
    *,
    pub_key: str | None = None,
    require_signature: bool = False,
    skip_elf_check: bool = False,
) -> dict:
    """Full offline verification of a .cpk.  Raises CPKError on any failure."""
    contents = read_archive(path)
    checks = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if not ok:
            raise CPKError("%s: %s" % (name, detail))

    check("archive structure", True,
          "%s, %d members" % (human_bytes(contents.size), 3 + (1 if contents.signature else 0)))
    check("manifest", True, "id=%s version=%s" % (contents.manifest["id"], contents.manifest["version"]))
    check("ui-schema", True, "version=%d" % contents.ui_schema["version"])

    # Decompress with the same 32 MiB ceiling the device enforces.
    binary = decompress_payload(contents.payload)
    check("payload decompression", True, "%s -> %s" % (human_bytes(len(contents.payload)), human_bytes(len(binary))))

    digest = sha256_hex(binary)
    check(
        "binary_sha256",
        digest == contents.manifest["binary_sha256"].lower(),
        "expected %s, got %s" % (contents.manifest["binary_sha256"], digest),
    )

    elf = None
    if skip_elf_check:
        checks.append({"name": "arch gate", "ok": True, "detail": "skipped"})
    else:
        elf = inspect_elf(binary)
        require_static_aarch64(elf)
        check("arch gate", True, "ELF64 LE aarch64, PT_INTERP=0, %s" % human_bytes(len(binary)))

    signed = bool(contents.signature)
    if require_signature and not pub_key:
        raise CPKError(
            "--require-signature needs --pub-key: an unverified signature cannot "
            "be accepted as proof of authenticity"
        )
    if require_signature and not signed:
        raise CPKError("signature required but signature.sig is missing")

    signature_state = "absent"
    if signed:
        key = load_public_key(pub_key) if pub_key else None
        message = canonical_signing_payload(contents.manifest_raw, contents.ui_raw, contents.payload)
        if key is None:
            signature_state = "present (unverified: no --pub-key)"
            checks.append({"name": "signature", "ok": True, "detail": signature_state})
        else:
            if not ed25519_pure.verify(key, message, contents.signature):
                raise CPKError("signature verification failed for the supplied public key")
            signature_state = "valid"
            check("signature", True, "Ed25519 over canonical payload")
    else:
        checks.append({"name": "signature", "ok": True, "detail": "absent (unsigned package)"})

    return {
        "path": path,
        "ok": True,
        "id": contents.manifest["id"],
        "version": contents.manifest["version"],
        "package_sha256": contents.sha256,
        "archive_bytes": contents.size,
        "payload_bytes": len(contents.payload),
        "binary_bytes": len(binary),
        "binary_sha256": digest,
        "signed": signed,
        "signature_state": signature_state,
        "elf": elf.as_dict() if elf else None,
        "checks": checks,
        "warnings": contents.warnings,
    }


# ---------------------------------------------------------------------------
# inspect
# ---------------------------------------------------------------------------
def inspect(path: str) -> dict:
    contents = read_archive(path)
    binary = decompress_payload(contents.payload)
    elf = inspect_elf(binary) if binary[:4] == ELF_MAGIC else None
    static_ok = False
    arch_error = ""
    if elf is not None:
        try:
            require_static_aarch64(elf)
            static_ok = True
        except CPKError as exc:
            arch_error = str(exc)
    manifest = contents.manifest
    return {
        "path": path,
        "package_sha256": contents.sha256,
        "archive_bytes": contents.size,
        "manifest": manifest,
        "ui_schema": {
            "version": contents.ui_schema.get("version"),
            "title": contents.ui_schema.get("title", ""),
            "fields": _count_fields(contents.ui_schema),
        },
        "payload": {
            "compressed_bytes": len(contents.payload),
            "raw_bytes": len(binary),
            "ratio": (len(contents.payload) / len(binary)) if binary else 0.0,
        },
        "elf": elf.as_dict() if elf else None,
        "static_aarch64": static_ok,
        "arch_error": arch_error,
        "signature": {
            "present": bool(contents.signature),
            "bytes": len(contents.signature),
        },
        "warnings": contents.warnings,
    }


def _count_fields(schema: dict) -> int:
    total = len(schema.get("fields", []))
    for section in schema.get("sections", []):
        total += len(section.get("fields", []))
    return total


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _print_report(title: str, report: dict, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return
    print(title)
    for key, value in report.items():
        if key in ("manifest", "ui_schema", "elf", "checks", "warnings", "signature"):
            continue
        print("  %-18s %s" % (key + ":", value))
    if report.get("elf"):
        elf = report["elf"]
        print("  %-18s %s %s %s, PT_INTERP=%d" % (
            "elf:", elf["class"], elf["endianness"], elf["arch"], elf["interp_count"]))
    for entry in report.get("checks", []):
        print("  %-18s %s %s" % (entry["name"] + ":", "PASS" if entry["ok"] else "FAIL", entry["detail"]))
    for warning in report.get("warnings", []):
        print("  WARN: %s" % warning)


def cmd_keygen(args) -> int:
    seed = os.urandom(ed25519_pure.KEY_SIZE)
    pub, _ = ed25519_pure.generate_keypair(seed)
    comment = args.comment or "zteplus-cpk"

    for path, data, mode in (
        (args.out_priv, ed25519_pure.openssh_private_key(seed, comment), 0o600),
        (args.out_pub, base64.b64encode(pub) + b"\n", 0o644),
        (args.out_pub + ".pub", ed25519_pure.openssh_public_key(seed, comment), 0o644),
    ):
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            os.chmod(path, mode)
        except OSError:
            pass

    b64 = base64.b64encode(pub).decode("ascii")
    print("Ed25519 keypair generated")
    print("  private key      %s  (OpenSSH format, 0600)" % args.out_priv)
    print("  public key       %s  (raw base64, one line)" % args.out_pub)
    print("  ssh public key   %s.pub" % args.out_pub)
    print("")
    print("Add this to the device config.json under auth.trusted_ed25519_keys:")
    print('  "trusted_ed25519_keys": ["%s"]' % b64)
    print("")
    print("Public key (base64, raw 32 bytes):")
    print("  %s" % b64)
    return 0


def cmd_pack(args) -> int:
    report = pack(
        args.manifest,
        args.ui_schema,
        args.binary,
        args.out,
        sign_key=args.sign_key,
        skip_elf_check=args.skip_elf_check,
        update_sha256=args.update_sha256,
        log=lambda msg: print("[pack] %s" % msg),
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print("packed %s" % report["out"])
        print("  id/version        %s %s" % (report["id"], report["version"]))
        print("  package           %s  sha256=%s" % (human_bytes(report["bytes"]), report["package_sha256"]))
        print("  payload           %s raw -> %s xz (%.1f%%)"
              % (human_bytes(report["binary_bytes"]), human_bytes(report["payload_bytes"]),
                 report["compression_ratio"] * 100))
        print("  binary_sha256     %s" % report["binary_sha256"])
        print("  signed            %s" % ("yes" if report["signed"] else "no"))
        if report["elf"]:
            elf = report["elf"]
            print("  elf               %s %s %s, PT_INTERP=%d"
                  % (elf["class"], elf["endianness"], elf["arch"], elf["interp_count"]))
    return 0


def cmd_verify(args) -> int:
    try:
        report = verify(
            args.package,
            pub_key=args.pub_key,
            require_signature=args.require_signature,
            skip_elf_check=args.skip_elf_check,
        )
    except CPKError as exc:
        if args.json:
            print(json.dumps({"path": args.package, "ok": False, "error": str(exc)}, indent=2))
        else:
            print("FAIL %s" % exc, file=sys.stderr)
        return 1
    _print_report("OK %s" % report["path"], report, as_json=args.json)
    return 0


def cmd_inspect(args) -> int:
    try:
        report = inspect(args.package)
    except CPKError as exc:
        if args.json:
            print(json.dumps({"path": args.package, "ok": False, "error": str(exc)}, indent=2))
        else:
            print("FAIL %s" % exc, file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    manifest = report["manifest"]
    print("package %s" % report["path"])
    print("  sha256            %s" % report["package_sha256"])
    print("  archive size      %s" % human_bytes(report["archive_bytes"]))
    print("  id                %s" % manifest.get("id"))
    print("  name              %s" % manifest.get("name"))
    print("  version           %s" % manifest.get("version"))
    print("  firmware_min      %s" % manifest.get("firmware_min"))
    print("  arch / memory     %s / %s MiB" % (manifest.get("arch"), manifest.get("memory_mb")))
    print("  entry / args      %s %s" % (manifest.get("entry"), manifest.get("args") or ""))
    print("  autostart         %s" % manifest.get("autostart", False))
    ports = manifest.get("ports") or []
    print("  ports             %s" % (", ".join("%s/%s" % (p.get("proto"), p.get("port")) for p in ports) or "-"))
    print("  binary_sha256     %s" % manifest.get("binary_sha256"))
    payload = report["payload"]
    print("  payload           %s xz -> %s raw (%.1f%%)"
          % (human_bytes(payload["compressed_bytes"]), human_bytes(payload["raw_bytes"]),
             payload["ratio"] * 100))
    if report["elf"]:
        elf = report["elf"]
        print("  elf               %s %s %s, PT_INTERP=%d, static=%s"
              % (elf["class"], elf["endianness"], elf["arch"], elf["interp_count"],
                 report["static_aarch64"]))
    elif report["arch_error"]:
        print("  elf               %s" % report["arch_error"])
    sig = report["signature"]
    print("  signature         %s" % ("present (%d bytes)" % sig["bytes"] if sig["present"] else "absent"))
    ui = report["ui_schema"]
    print("  ui-schema         v%s %r, %d fields" % (ui["version"], ui["title"], ui["fields"]))
    for warning in report["warnings"]:
        print("  WARN: %s" % warning)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cpk_pack.py",
        description="Package, sign, verify and inspect zteplus .cpk plugins.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    keygen = sub.add_parser("keygen", help="generate an Ed25519 signing keypair")
    keygen.add_argument("--out-priv", required=True, help="OpenSSH-format private key path")
    keygen.add_argument("--out-pub", required=True,
                        help="public key path (raw base64, ready for config.json)")
    keygen.add_argument("--comment", default="", help="key comment")
    keygen.set_defaults(func=cmd_keygen)

    packer = sub.add_parser("pack", help="validate, compress and package a .cpk")
    packer.add_argument("--manifest", required=True)
    packer.add_argument("--ui-schema", required=True)
    packer.add_argument("--binary", required=True, help="static aarch64 ELF payload")
    packer.add_argument("--out", required=True, help="output .cpk path")
    packer.add_argument("--sign-key", default="", help="Ed25519 private key (optional)")
    packer.add_argument("--skip-elf-check", action="store_true",
                        help="development only: skip the ELF64/AArch64/PT_INTERP gate")
    packer.add_argument("--update-sha256", action="store_true",
                        help="overwrite a stale binary_sha256 in the manifest")
    packer.add_argument("--json", action="store_true")
    packer.set_defaults(func=cmd_pack)

    verifier = sub.add_parser("verify", help="verify a .cpk offline")
    verifier.add_argument("package")
    verifier.add_argument("--pub-key", default="",
                          help="Ed25519 public key (base64, file, or ssh-ed25519 line)")
    verifier.add_argument("--require-signature", action="store_true",
                          help="fail when signature.sig is missing")
    verifier.add_argument("--skip-elf-check", action="store_true")
    verifier.add_argument("--json", action="store_true")
    verifier.set_defaults(func=cmd_verify)

    inspector = sub.add_parser("inspect", help="print a human/JSON summary")
    inspector.add_argument("package")
    inspector.add_argument("--json", action="store_true")
    inspector.set_defaults(func=cmd_inspect)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except CPKError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
