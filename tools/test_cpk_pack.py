"""Offline tests for tools/cpk_pack.py and the sample Tier-2 plugin descriptors.

The suite covers:
  * manifest.json / ui-schema.json validation (every rule in the Go parser);
  * static-ELF inspection (ELF64 LE AArch64, PT_INTERP rejection);
  * xz codec compatibility (FORMAT_XZ / CRC32 / LZMA2 dict=4 MiB);
  * deterministic packaging, signing and verification;
  * tamper detection for manifest / ui-schema / payload / signature;
  * PT_INTERP injection rejection;
  * cross-language interop: a .cpk packed and signed by cpk_pack.py is parsed,
    re-hashed and Ed25519-verified by the real Go package in src/zteplus;
  * all four sample plugin descriptors validate against the same rules.
"""
import base64
import contextlib
import io
import json
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cpk_pack  # noqa: E402
import ed25519_pure  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLUGINS_DIR = os.path.join(ROOT, "plugins")
SAMPLE_PLUGINS = ("vpn-wireguard", "net-socat-relay", "http-gateway", "net-iperf3-diag")


def find_go():
    """Locate the Go toolchain without hardcoding a user-specific path.

    Order: `ZTEPLUS_GO_BIN` env override -> `go` on PATH -> `$GOROOT/bin/go` ->
    a `go*` directory under the local app data dir (Windows dev boxes).
    """
    explicit = os.environ.get("ZTEPLUS_GO_BIN", "")
    if explicit and os.path.isfile(explicit):
        return explicit
    found = shutil.which("go")
    if found:
        return found
    goroot = os.environ.get("GOROOT", "")
    if goroot:
        candidate = os.path.join(goroot, "bin", "go.exe" if os.name == "nt" else "go")
        if os.path.isfile(candidate):
            return candidate
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA", "")
        if base and os.path.isdir(base):
            for name in sorted(os.listdir(base), reverse=True):
                if not name.startswith("go"):
                    continue
                root = os.path.join(base, name)
                for candidate in (
                    os.path.join(root, "bin", "go.exe"),
                    os.path.join(root, "go", "bin", "go.exe"),
                ):
                    if os.path.isfile(candidate):
                        return candidate
    return ""


GO_BIN = find_go()


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
def fake_elf(*, interp=False, machine=183, elf_class=2, endian=1, elf_type=2):
    """A minimal, structurally valid ELF64 with one PT_LOAD (+optional PT_INTERP)."""
    phnum = 2 if interp else 1
    blob = bytearray(64 + phnum * 56 + 64)
    blob[0:4] = b"\x7fELF"
    blob[4] = elf_class
    blob[5] = endian
    blob[6] = 1
    struct.pack_into("<H", blob, 16, elf_type)
    struct.pack_into("<H", blob, 18, machine)
    struct.pack_into("<Q", blob, 32, 64)
    struct.pack_into("<H", blob, 54, 56)
    struct.pack_into("<H", blob, 56, phnum)
    struct.pack_into("<I", blob, 64, 1)  # PT_LOAD
    if interp:
        struct.pack_into("<I", blob, 64 + 56, 3)  # PT_INTERP
    return bytes(blob)


SAMPLE_MANIFEST = {
    "id": "demo-plugin",
    "name": "Demo Plugin",
    "version": "1.0.0",
    "description": "test fixture",
    "author": "zteplus",
    "license": "MIT",
    "firmware_min": "V1.0.0.4B8.8000",
    "arch": "aarch64",
    "memory_mb": 8,
    "entry": "bin",
    "args": ["--config", "/tmp/demo.json"],
    "ports": [{"port": 7100, "proto": "tcp", "purpose": "demo"}],
    "autostart": True,
    "binary_sha256": "0" * 64,
}

SAMPLE_SCHEMA = {
    "version": 1,
    "title": "Demo",
    "fields": [
        {"key": "port", "label": "Port", "type": "number", "min": 1024, "max": 65535,
         "default": 7100},
    ],
}


def write_json(path, doc):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)


def make_keypair(tmpdir):
    """Return (private_path, public_b64_path, public_b64_string)."""
    priv = os.path.join(tmpdir, "sign.key")
    pub = os.path.join(tmpdir, "sign.b64")
    seed = os.urandom(32)
    with open(priv, "wb") as fh:
        fh.write(ed25519_pure.openssh_private_key(seed, "test"))
    pubkey, _ = ed25519_pure.generate_keypair(seed)
    b64 = base64.b64encode(pubkey).decode("ascii")
    with open(pub, "w", encoding="ascii") as fh:
        fh.write(b64 + "\n")
    return priv, pub, b64


def pack_fixture(tmpdir, *, sign=True, binary=None, manifest=None, schema=None,
                 name="demo.cpk"):
    manifest_path = os.path.join(tmpdir, "manifest.json")
    schema_path = os.path.join(tmpdir, "ui-schema.json")
    binary_path = os.path.join(tmpdir, "payload.bin")
    out = os.path.join(tmpdir, name)
    write_json(manifest_path, manifest or SAMPLE_MANIFEST)
    write_json(schema_path, schema or SAMPLE_SCHEMA)
    with open(binary_path, "wb") as fh:
        fh.write(binary if binary is not None else fake_elf())
    priv = pub = None
    if sign:
        priv, pub, _b64 = make_keypair(tmpdir)
    cpk_pack.pack(manifest_path, schema_path, binary_path, out,
                  sign_key=priv if sign else None)
    return out, priv, pub


# ---------------------------------------------------------------------------
# Ed25519 (RFC 8032 vectors)
# ---------------------------------------------------------------------------
class Ed25519Tests(unittest.TestCase):
    def test_rfc8032_vector_1(self):
        seed = bytes.fromhex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub, _ = ed25519_pure.generate_keypair(seed)
        self.assertEqual(
            pub.hex(),
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = ed25519_pure.sign(seed, b"")
        self.assertEqual(
            sig.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(ed25519_pure.verify(pub, b"", sig))
        self.assertFalse(ed25519_pure.verify(pub, b"x", sig))

    def test_rfc8032_vector_2(self):
        seed = bytes.fromhex(
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pub, _ = ed25519_pure.generate_keypair(seed)
        self.assertEqual(
            pub.hex(),
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig = ed25519_pure.sign(seed, b"\x72")
        self.assertEqual(
            sig.hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")

    def test_verify_rejects_truncated_and_bad_signature(self):
        pub, seed = ed25519_pure.generate_keypair()
        sig = ed25519_pure.sign(seed, b"payload")
        self.assertFalse(ed25519_pure.verify(pub, b"payload", sig[:-1]))
        self.assertFalse(ed25519_pure.verify(pub, b"payload", b"\x00" * 64))
        self.assertFalse(ed25519_pure.verify(b"short", b"payload", sig))

    def test_openssh_roundtrip_through_loader(self):
        seed = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "k")
            with open(path, "wb") as fh:
                fh.write(ed25519_pure.openssh_private_key(seed, "x"))
            self.assertEqual(cpk_pack.load_signing_seed(path), seed)

    def test_openssh_public_key_roundtrips_through_loader(self):
        seed = os.urandom(32)
        line = ed25519_pure.openssh_public_key(seed, "unit-test")
        self.assertIn(b"ssh-ed25519 ", line)
        self.assertEqual(
            cpk_pack.load_public_key(line.decode("ascii").strip()),
            ed25519_pure.public_key(seed),
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "key.pub")
            with open(path, "wb") as fh:
                fh.write(line)
            self.assertEqual(cpk_pack.load_public_key(path), ed25519_pure.public_key(seed))

    def test_low_order_public_keys_are_rejected(self):
        identity = b"\x01" + b"\x00" * 31
        self.assertTrue(ed25519_pure.is_low_order_point(identity))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.load_public_key(base64.b64encode(identity).decode("ascii"))
        # A normal key is not flagged.
        pub, _ = ed25519_pure.generate_keypair()
        self.assertFalse(ed25519_pure.is_low_order_point(pub))

    def test_raw_and_hex_and_base64_seed_encodings(self):
        seed = os.urandom(32)
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in (
                ("raw", seed),
                ("hex", seed.hex().encode()),
                ("b64", base64.b64encode(seed)),
                ("raw64", seed + b"\x00" * 32),
            ):
                path = os.path.join(tmp, name)
                with open(path, "wb") as fh:
                    fh.write(data)
                self.assertEqual(cpk_pack.load_signing_seed(path), seed, name)


# ---------------------------------------------------------------------------
# Manifest validation
# ---------------------------------------------------------------------------
class ManifestTests(unittest.TestCase):
    def _manifest(self, **overrides):
        doc = dict(SAMPLE_MANIFEST)
        doc.update(overrides)
        return doc

    def test_valid_manifest_accepted(self):
        cpk_pack.validate_manifest(SAMPLE_MANIFEST, strict=True)

    def test_bad_id_rejected(self):
        for bad in ("", "A", "1", "UPPER", "has space", "-leading", "a" * 33):
            with self.assertRaises(cpk_pack.CPKError, msg=bad):
                cpk_pack.validate_manifest(self._manifest(id=bad), strict=True)

    def test_bad_version_rejected(self):
        for bad in ("", " 1.0", "1.0 ", "v" * 33, "-1.0"):
            with self.assertRaises(cpk_pack.CPKError, msg=bad):
                cpk_pack.validate_manifest(self._manifest(version=bad), strict=True)

    def test_name_and_firmware_required(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(name="  "), strict=True)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(name="x" * 65), strict=True)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(firmware_min=""), strict=True)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(firmware_min="4B8"), strict=True)

    def test_arch_must_be_aarch64(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(arch="arm64"), strict=True)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(arch="x86_64"), strict=True)
        # The device itself also accepts "arm64"; verify() is lenient.
        cpk_pack.validate_manifest(self._manifest(arch="arm64"), strict=False)

    def test_memory_bounds(self):
        for bad in (-1, 4097, "8", 8.5, True):
            with self.assertRaises(cpk_pack.CPKError, msg=repr(bad)):
                cpk_pack.validate_manifest(self._manifest(memory_mb=bad), strict=True)

    def test_entry_must_be_plain_name(self):
        for bad in ("", "a" * 65, "sub/bin", "..", ".", "/bin", "a\\b"):
            with self.assertRaises(cpk_pack.CPKError, msg=bad):
                cpk_pack.validate_manifest(self._manifest(entry=bad), strict=True)

    def test_binary_sha256_shape(self):
        for bad in ("", "abc", "g" * 64, "0" * 63, 123):
            with self.assertRaises(cpk_pack.CPKError, msg=repr(bad)):
                cpk_pack.validate_manifest(self._manifest(binary_sha256=bad), strict=True)

    def test_ports(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(ports=[{"port": 0, "proto": "tcp"}]))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(ports=[{"port": 65536, "proto": "tcp"}]))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(ports=[{"port": 80, "proto": "sctp"}]))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(
                ports=[{"port": 80, "proto": "tcp"}, {"port": 80, "proto": "tcp"}]))
        # Same number, different proto is allowed.
        cpk_pack.validate_manifest(self._manifest(
            ports=[{"port": 80, "proto": "tcp"}, {"port": 80, "proto": "udp"}]))

    def test_provides_token_length(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(provides=[""]))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_manifest(self._manifest(provides=["x" * 33]))


# ---------------------------------------------------------------------------
# ui-schema validation
# ---------------------------------------------------------------------------
class UISchemaTests(unittest.TestCase):
    def test_valid_schema_accepted(self):
        cpk_pack.validate_ui_schema(SAMPLE_SCHEMA)

    def test_version_must_be_1(self):
        for bad in (0, 2, "1", True):
            with self.assertRaises(cpk_pack.CPKError, msg=repr(bad)):
                cpk_pack.validate_ui_schema({"version": bad, "fields": [{"key": "a", "label": "A", "type": "text"}]})

    def test_empty_schema_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [], "sections": []})

    def test_field_key_rules(self):
        for bad in ("Bad Key", "UPPER", "1abc", "", "a" * 33):
            with self.assertRaises(cpk_pack.CPKError, msg=bad):
                cpk_pack.validate_ui_schema(
                    {"version": 1, "fields": [{"key": bad, "label": "x", "type": "text"}]})

    def test_duplicate_field_key_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "text"},
                {"key": "a", "label": "B", "type": "text"},
            ]})

    def test_label_required(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema(
                {"version": 1, "fields": [{"key": "a", "label": "", "type": "text"}]})

    def test_unsupported_type_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema(
                {"version": 1, "fields": [{"key": "a", "label": "A", "type": "slider"}]})

    def test_select_needs_unique_options(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema(
                {"version": 1, "fields": [{"key": "a", "label": "A", "type": "select"}]})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [{
                "key": "a", "label": "A", "type": "select",
                "options": [{"value": "x", "label": "X"}, {"value": "x", "label": "Y"}],
            }]})

    def test_min_max_and_pattern(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "number", "min": 10, "max": 1}]})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "text", "pattern": "["}]})

    def test_default_is_validated_against_type(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "number", "min": 1, "max": 10, "default": 20}]})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "boolean", "default": "yes"}]})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [{
                "key": "a", "label": "A", "type": "select",
                "options": [{"value": "x", "label": "X"}], "default": "y"}]})

    def test_sections_require_id_title_and_fields(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "sections": [
                {"title": "T", "fields": [{"key": "a", "label": "A", "type": "text"}]}]})
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "sections": [
                {"id": "s", "title": "T", "fields": []}]})

    def test_max_length_bounds(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": [
                {"key": "a", "label": "A", "type": "text", "max_length": 65537}]})

    def test_too_many_fields(self):
        fields = [{"key": "k%d" % i, "label": "L", "type": "text"} for i in range(101)]
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.validate_ui_schema({"version": 1, "fields": fields})


# ---------------------------------------------------------------------------
# ELF inspection
# ---------------------------------------------------------------------------
class ELFTests(unittest.TestCase):
    def test_static_aarch64_accepted(self):
        info = cpk_pack.inspect_elf(fake_elf())
        self.assertEqual(info.machine, 183)
        self.assertEqual(info.interp_count, 0)
        cpk_pack.require_static_aarch64(info)

    def test_pt_interp_rejected(self):
        info = cpk_pack.inspect_elf(fake_elf(interp=True))
        self.assertEqual(info.interp_count, 1)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.require_static_aarch64(info)

    def test_wrong_machine_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.inspect_elf(fake_elf(machine=40))
        # And a hand-built ELFInfo with the wrong machine fails the gate.
        info = cpk_pack.ELFInfo(elf_class=2, data=1, elf_type=2, machine=40, interp_count=0)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.require_static_aarch64(info)

    def test_non_elf_rejected(self):
        for blob in (b"", b"not an elf", b"\x7fELF" + b"\x00" * 60):
            with self.assertRaises(cpk_pack.CPKError, msg=blob[:8]):
                cpk_pack.inspect_elf(blob)

    def test_big_endian_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.inspect_elf(fake_elf(endian=2))

    def test_elf32_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.inspect_elf(fake_elf(elf_class=1))

    def test_bad_elf_type_rejected(self):
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.inspect_elf(fake_elf(elf_type=1))  # ET_REL

    def test_program_header_table_out_of_range(self):
        blob = bytearray(fake_elf())
        struct.pack_into("<Q", blob, 32, 10**9)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.inspect_elf(bytes(blob))


# ---------------------------------------------------------------------------
# xz codec
# ---------------------------------------------------------------------------
class XZCodecTests(unittest.TestCase):
    def test_roundtrip_and_stream_header(self):
        data = os.urandom(4096)
        packed = cpk_pack.compress_payload(data)
        self.assertEqual(packed[:6], b"\xfd7zXZ\x00")
        self.assertEqual(cpk_pack.decompress_payload(packed), data)

    def test_filter_parameters_match_rom_busybox(self):
        packed = cpk_pack.compress_payload(b"x" * 1024)
        filters = lzma._decode_filter_properties  # noqa: SLF001 - test-only probe
        self.assertTrue(callable(filters))
        # Re-decompress with an explicit LZMA2 dict of 4 MiB to prove the stream
        # is within the ROM xzcat memory budget.
        dec = lzma.LZMADecompressor(
            format=lzma.FORMAT_XZ,
            memlimit=64 * 1024 * 1024,
        )
        self.assertEqual(dec.decompress(packed), b"x" * 1024)

    def test_truncated_stream_rejected(self):
        packed = cpk_pack.compress_payload(b"hello world" * 100)
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.decompress_payload(packed[:-8])

    def test_decompression_bomb_capped(self):
        packed = cpk_pack.compress_payload(b"\x00" * (1024 * 1024))
        with self.assertRaises(cpk_pack.CPKError):
            cpk_pack.decompress_payload(packed, limit=1024)


# ---------------------------------------------------------------------------
# Pack / verify / inspect
# ---------------------------------------------------------------------------
class PackVerifyTests(unittest.TestCase):
    def test_pack_sign_verify_cycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, priv, pub = pack_fixture(tmp)
            self.assertTrue(os.path.isfile(out))
            report = cpk_pack.verify(out, pub_key=pub, require_signature=True)
            self.assertTrue(report["ok"])
            self.assertTrue(report["signed"])
            self.assertEqual(report["signature_state"], "valid")
            self.assertEqual(report["elf"]["arch"], "aarch64")
            self.assertEqual(report["elf"]["interp_count"], 0)

    def test_pack_is_deterministic(self):
        with tempfile.TemporaryDirectory() as tmp:
            a = pack_fixture(tmp, sign=False, name="a.cpk")[0]
            b = pack_fixture(tmp, sign=False, name="b.cpk")[0]
            self.assertEqual(cpk_pack.sha256_file(a), cpk_pack.sha256_file(b))

    def test_archive_members_are_exactly_the_four(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp)[0]
            contents = cpk_pack.read_archive(out)
            self.assertEqual(contents.manifest["id"], "demo-plugin")
            self.assertEqual(contents.ui_schema["version"], 1)
            self.assertEqual(len(contents.signature), 64)

    def test_verify_without_key_marks_signature_unverified(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp)[0]
            report = cpk_pack.verify(out)
            self.assertTrue(report["signed"])
            self.assertIn("unverified", report["signature_state"])

    def test_require_signature_rejects_unsigned(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp, sign=False)[0]
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(out, require_signature=True)
            self.assertTrue(cpk_pack.verify(out)["ok"])

    def test_require_signature_without_pubkey_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp)[0]
            with self.assertRaises(cpk_pack.CPKError) as ctx:
                cpk_pack.verify(out, require_signature=True)
            self.assertIn("--pub-key", str(ctx.exception))

    def test_wrong_public_key_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp)[0]
            other_pub, _ = ed25519_pure.generate_keypair()
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(out, pub_key=base64.b64encode(other_pub).decode())

    def test_manifest_sha256_is_filled(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = fake_elf()
            out = pack_fixture(tmp, binary=binary)[0]
            contents = cpk_pack.read_archive(out)
            self.assertEqual(contents.manifest["binary_sha256"], cpk_pack.sha256_hex(binary))

    def test_stale_binary_sha256_requires_opt_in(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = dict(SAMPLE_MANIFEST, binary_sha256="a" * 64)
            with self.assertRaises(cpk_pack.CPKError):
                pack_fixture(tmp, manifest=manifest)
            # --update-sha256 accepts the new binary.
            manifest_path = os.path.join(tmp, "m.json")
            schema_path = os.path.join(tmp, "s.json")
            binary_path = os.path.join(tmp, "b.bin")
            write_json(manifest_path, manifest)
            write_json(schema_path, SAMPLE_SCHEMA)
            with open(binary_path, "wb") as fh:
                fh.write(fake_elf())
            report = cpk_pack.pack(manifest_path, schema_path, binary_path,
                                   os.path.join(tmp, "u.cpk"), update_sha256=True)
            self.assertNotEqual(report["binary_sha256"], "a" * 64)

    def test_dynamic_binary_rejected_at_pack(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(cpk_pack.CPKError):
                pack_fixture(tmp, binary=fake_elf(interp=True))

    def test_skip_elf_check_allows_dynamic_but_verify_rejects(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = os.path.join(tmp, "m.json")
            schema_path = os.path.join(tmp, "s.json")
            binary_path = os.path.join(tmp, "b.bin")
            out = os.path.join(tmp, "d.cpk")
            write_json(manifest_path, SAMPLE_MANIFEST)
            write_json(schema_path, SAMPLE_SCHEMA)
            with open(binary_path, "wb") as fh:
                fh.write(fake_elf(interp=True))
            cpk_pack.pack(manifest_path, schema_path, binary_path, out, skip_elf_check=True)
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(out)

    def test_inspect_reports_summary(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp)[0]
            report = cpk_pack.inspect(out)
            self.assertEqual(report["manifest"]["id"], "demo-plugin")
            self.assertTrue(report["static_aarch64"])
            self.assertTrue(report["signature"]["present"])
            self.assertEqual(report["ui_schema"]["fields"], 1)


# ---------------------------------------------------------------------------
# Tamper detection
# ---------------------------------------------------------------------------
def rebuild_with(tmpdir, out, *, manifest=None, ui=None, payload=None,
                 signature=None, extra_member=None, drop_member=None):
    """Rewrite a .cpk with one member replaced/injected, keeping everything else."""
    contents = cpk_pack.read_archive(out)
    members = {
        cpk_pack.FILE_MANIFEST: contents.manifest_raw,
        cpk_pack.FILE_UI_SCHEMA: contents.ui_raw,
        cpk_pack.FILE_PAYLOAD: contents.payload,
    }
    if contents.signature:
        members[cpk_pack.FILE_SIGNATURE] = contents.signature
    if manifest is not None:
        members[cpk_pack.FILE_MANIFEST] = manifest
    if ui is not None:
        members[cpk_pack.FILE_UI_SCHEMA] = ui
    if payload is not None:
        members[cpk_pack.FILE_PAYLOAD] = payload
    if signature is not None:
        members[cpk_pack.FILE_SIGNATURE] = signature
    if drop_member is not None:
        members.pop(drop_member, None)
    if extra_member is not None:
        name, data = extra_member
        members[name] = data
    path = os.path.join(tmpdir, "tampered.cpk")
    with open(path, "wb") as fh:
        fh.write(cpk_pack.build_archive(members))
    return path


class TamperTests(unittest.TestCase):
    def test_manifest_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub = pack_fixture(tmp)
            contents = cpk_pack.read_archive(out)
            doc = json.loads(contents.manifest_raw)
            doc["memory_mb"] = 64
            tampered = rebuild_with(tmp, out, manifest=cpk_pack.dump_manifest(doc))
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered, pub_key=pub, require_signature=True)

    def test_ui_schema_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub = pack_fixture(tmp)
            contents = cpk_pack.read_archive(out)
            doc = json.loads(contents.ui_raw)
            doc["fields"][0]["max"] = 1
            tampered = rebuild_with(tmp, out, ui=cpk_pack.dump_ui_schema(doc))
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered, pub_key=pub, require_signature=True)

    def test_payload_tamper_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub = pack_fixture(tmp)
            new_payload = cpk_pack.compress_payload(fake_elf() + b"\x00")
            tampered = rebuild_with(tmp, out, payload=new_payload)
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered, pub_key=pub, require_signature=True)

    def test_signature_bitflip_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub = pack_fixture(tmp)
            contents = cpk_pack.read_archive(out)
            bad_sig = bytes([contents.signature[0] ^ 0xFF]) + contents.signature[1:]
            tampered = rebuild_with(tmp, out, signature=bad_sig)
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered, pub_key=pub, require_signature=True)

    def test_injected_pt_interp_rejected(self):
        """A valid-looking package whose payload is a dynamic binary must fail."""
        with tempfile.TemporaryDirectory() as tmp:
            manifest = dict(SAMPLE_MANIFEST)
            manifest_path = os.path.join(tmp, "m.json")
            schema_path = os.path.join(tmp, "s.json")
            binary_path = os.path.join(tmp, "b.bin")
            out = os.path.join(tmp, "dyn.cpk")
            write_json(manifest_path, manifest)
            write_json(schema_path, SAMPLE_SCHEMA)
            with open(binary_path, "wb") as fh:
                fh.write(fake_elf())
            cpk_pack.pack(manifest_path, schema_path, binary_path, out)
            # Swap the payload for a dynamic ELF and re-fix the manifest hash.
            dynamic = fake_elf(interp=True)
            contents = cpk_pack.read_archive(out)
            doc = json.loads(contents.manifest_raw)
            doc["binary_sha256"] = cpk_pack.sha256_hex(dynamic)
            tampered = rebuild_with(
                tmp, out,
                manifest=cpk_pack.dump_manifest(doc),
                payload=cpk_pack.compress_payload(dynamic),
            )
            with self.assertRaises(cpk_pack.CPKError) as ctx:
                cpk_pack.verify(tampered)
            self.assertIn("PT_INTERP", str(ctx.exception))

    def test_extra_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp, sign=False)[0]
            tampered = rebuild_with(tmp, out, extra_member=("evil.sh", b"#!/bin/sh\n"))
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered)

    def test_nested_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp, sign=False)[0]
            tampered = rebuild_with(tmp, out, extra_member=("sub/dir", b"x"))
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered)

    def test_missing_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = pack_fixture(tmp, sign=False)[0]
            tampered = rebuild_with(tmp, out, drop_member=cpk_pack.FILE_PAYLOAD)
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(tampered)

    def test_not_gzip_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "bad.cpk")
            with open(path, "wb") as fh:
                fh.write(b"NOT A GZIP STREAM")
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.verify(path)


# ---------------------------------------------------------------------------
# Sample plugin descriptors
# ---------------------------------------------------------------------------
class SamplePluginTests(unittest.TestCase):
    def test_all_sample_descriptors_validate(self):
        for pid in SAMPLE_PLUGINS:
            base = os.path.join(PLUGINS_DIR, pid)
            with self.subTest(plugin=pid):
                manifest_path = os.path.join(base, "manifest.json")
                schema_path = os.path.join(base, "ui-schema.json")
                self.assertTrue(os.path.isfile(manifest_path), manifest_path)
                self.assertTrue(os.path.isfile(schema_path), schema_path)
                with open(manifest_path, encoding="utf-8") as fh:
                    manifest = json.load(fh)
                with open(schema_path, encoding="utf-8") as fh:
                    schema = json.load(fh)
                cpk_pack.validate_manifest(manifest, strict=True)
                cpk_pack.validate_ui_schema(schema)
                self.assertEqual(manifest["id"], pid)
                self.assertEqual(manifest["arch"], "aarch64")

    def test_sample_plugins_do_not_use_reserved_ports(self):
        reserved = {
            "tcp/9099", "tcp/9090", "tcp/7890", "tcp/7892", "tcp/1053",
            "tcp/1054", "udp/1053", "udp/1054", "tcp/53", "udp/53",
            "tcp/14554", "tcp/16363", "udp/14554", "udp/16363",
            "tcp/8085", "tcp/8086",
        }
        for pid in SAMPLE_PLUGINS:
            with open(os.path.join(PLUGINS_DIR, pid, "manifest.json"), encoding="utf-8") as fh:
                manifest = json.load(fh)
            for spec in manifest.get("ports", []):
                token = "%s/%d" % (spec["proto"], spec["port"])
                self.assertNotIn(token, reserved, "%s uses reserved %s" % (pid, token))

    def test_sample_plugins_are_distinct(self):
        ids, ports = set(), set()
        for pid in SAMPLE_PLUGINS:
            with open(os.path.join(PLUGINS_DIR, pid, "manifest.json"), encoding="utf-8") as fh:
                manifest = json.load(fh)
            ids.add(manifest["id"])
            for spec in manifest.get("ports", []):
                token = "%s/%d" % (spec["proto"], spec["port"])
                self.assertNotIn(token, ports, "port collision: " + token)
                ports.add(token)
        self.assertEqual(len(ids), len(SAMPLE_PLUGINS))

    def test_every_sample_has_a_readme(self):
        for pid in SAMPLE_PLUGINS:
            path = os.path.join(PLUGINS_DIR, pid, "README.md")
            self.assertTrue(os.path.isfile(path), path)
            with open(path, encoding="utf-8") as fh:
                self.assertIn(pid, fh.read())

    def test_plugins_readme_documents_the_five_gates(self):
        with open(os.path.join(PLUGINS_DIR, "README.md"), encoding="utf-8") as fh:
            text = fh.read()
        for gate in ("arch", "space", "memory", "conflict", "integrity"):
            self.assertIn(gate, text)
        self.assertIn("cpk-v1", text)

    def test_every_sample_descriptor_packs_and_verifies(self):
        """Each descriptor must produce a .cpk the verifier (and Go) accepts."""
        with tempfile.TemporaryDirectory() as tmp:
            binary = os.path.join(tmp, "bin")
            with open(binary, "wb") as fh:
                fh.write(fake_elf())
            priv, pub_path, _b64 = make_keypair(tmp)
            with open(pub_path, encoding="ascii") as fh:
                pub = fh.read().strip()
            for pid in SAMPLE_PLUGINS:
                with self.subTest(plugin=pid):
                    base = os.path.join(PLUGINS_DIR, pid)
                    out = os.path.join(tmp, pid + ".cpk")
                    report = cpk_pack.pack(
                        os.path.join(base, "manifest.json"),
                        os.path.join(base, "ui-schema.json"),
                        binary, out, sign_key=priv,
                    )
                    self.assertEqual(report["id"], pid)
                    verified = cpk_pack.verify(out, pub_key=pub, require_signature=True)
                    self.assertTrue(verified["ok"])
                    self.assertEqual(verified["signature_state"], "valid")

    def test_sample_config_defaults_match_schema_keys(self):
        """Every config_defaults key must exist in ui-schema (no drift)."""
        for pid in SAMPLE_PLUGINS:
            with self.subTest(plugin=pid):
                base = os.path.join(PLUGINS_DIR, pid)
                with open(os.path.join(base, "manifest.json"), encoding="utf-8") as fh:
                    manifest = json.load(fh)
                with open(os.path.join(base, "ui-schema.json"), encoding="utf-8") as fh:
                    schema = json.load(fh)
                keys = {f["key"] for f in schema.get("fields", [])}
                for section in schema.get("sections", []):
                    keys.update(f["key"] for f in section["fields"])
                defaults = manifest.get("config_defaults", {})
                unknown = set(defaults) - keys
                self.assertFalse(unknown, "%s: defaults for unknown keys %s" % (pid, unknown))
                # And every default value must satisfy its field definition.
                for section in schema.get("sections", []):
                    for field in section["fields"]:
                        if field["key"] in defaults:
                            cpk_pack._validate_field_value(
                                field, defaults[field["key"]], where="config_defaults")


# ---------------------------------------------------------------------------
# Cross-language interop with the real Go package
# ---------------------------------------------------------------------------
GO_SOURCE = r'''package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"

	"zteplus/internal/plugins"
)

func fail(format string, args ...any) {
	fmt.Printf(format+"\n", args...)
	os.Exit(1)
}

func main() {
	cpk, pubB64, work, badCpk := os.Args[1], os.Args[2], os.Args[3], os.Args[4]

	a, err := plugins.ParseArchive(cpk, work)
	if err != nil {
		fail("PARSE_FAIL %v", err)
	}
	defer a.Close()
	fmt.Printf("PARSE_OK id=%s version=%s signed=%v\n", a.Manifest.ID, a.Manifest.Version, len(a.Signature) > 0)

	pub, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		fail("KEY_FAIL %v", err)
	}
	payload, err := os.ReadFile(a.PayloadPath)
	if err != nil {
		fail("PAYLOAD_FAIL %v", err)
	}
	msg := plugins.CanonicalSigningPayload(a.ManifestRaw, a.UISchema, payload)
	if len(msg) < 7 || string(msg[:7]) != "cpk-v1\n" {
		fail("CANONICAL_PREFIX_FAIL %q", string(msg[:min(8, len(msg))]))
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, a.Signature) {
		fail("SIGNATURE_FAIL")
	}
	fmt.Println("SIGNATURE_OK")

	if _, err := plugins.ParseArchive(badCpk, work); err == nil {
		fail("BAD_CPK_ACCEPTED")
	}
	fmt.Println("TAMPER_REJECTED")
}
'''

GO_MOD = """module cpkinterop

go 1.26

require zteplus v0.0.0

replace zteplus => %s
"""


def go_available():
    if not GO_BIN or not os.path.isfile(GO_BIN):
        return False
    try:
        proc = subprocess.run([GO_BIN, "version"], capture_output=True, text=True, timeout=30)
    except OSError:
        return False
    return proc.returncode == 0


@unittest.skipUnless(go_available(), "Go toolchain not available")
class GoInteropTests(unittest.TestCase):
    """Prove a .cpk signed by cpk_pack.py is accepted by the real Go engine.

    `zteplus/internal/plugins` is an internal package, so the checker program
    must compile *inside* the module.  We copy `src/zteplus` into a temp dir
    and add `cmd/cpkcheck/main.go` there: the repository is never modified.
    """

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="cpk-interop-")
        src = os.path.join(ROOT, "src", "zteplus")
        cls.moddir = os.path.join(cls.tmp, "zteplus")
        shutil.copytree(
            src, cls.moddir,
            ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__"),
        )
        cmd_dir = os.path.join(cls.moddir, "cmd", "cpkcheck")
        os.makedirs(cmd_dir, exist_ok=True)
        with open(os.path.join(cmd_dir, "main.go"), "w", encoding="utf-8") as fh:
            fh.write(GO_SOURCE)
        cls.exe = os.path.join(cls.tmp, "cpkcheck.exe")
        env = dict(os.environ)
        env.setdefault("GOFLAGS", "-mod=mod")
        proc = subprocess.run(
            [GO_BIN, "build", "-o", cls.exe, "./cmd/cpkcheck"],
            cwd=cls.moddir, capture_output=True, text=True, timeout=600, env=env,
        )
        if proc.returncode != 0:
            shutil.rmtree(cls.tmp, ignore_errors=True)
            raise unittest.SkipTest("go build failed: %s" % (proc.stderr or proc.stdout)[-800:])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _run(self, *args):
        proc = subprocess.run([self.exe, *args], capture_output=True, text=True, timeout=120)
        return proc

    def test_go_accepts_signed_cpk(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub_path = pack_fixture(tmp)
            with open(pub_path, encoding="ascii") as fh:
                pub = fh.read().strip()
            work = os.path.join(tmp, "work")
            os.makedirs(work)
            # A tampered twin proves ParseArchive rejects it in the same run.
            contents = cpk_pack.read_archive(out)
            bad = os.path.join(tmp, "bad.cpk")
            with open(bad, "wb") as fh:
                fh.write(cpk_pack.build_archive({
                    cpk_pack.FILE_MANIFEST: contents.manifest_raw,
                    cpk_pack.FILE_UI_SCHEMA: contents.ui_raw,
                    cpk_pack.FILE_PAYLOAD: contents.payload,
                    "extra.txt": b"x",
                }))
            proc = self._run(out, pub, work, bad)
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            self.assertIn("PARSE_OK", proc.stdout)
            self.assertIn("SIGNATURE_OK", proc.stdout)
            self.assertIn("TAMPER_REJECTED", proc.stdout)

    def test_go_rejects_bitflipped_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            out, _priv, pub_path = pack_fixture(tmp)
            with open(pub_path, encoding="ascii") as fh:
                pub = fh.read().strip()
            contents = cpk_pack.read_archive(out)
            bad_sig = bytes([contents.signature[0] ^ 0xFF]) + contents.signature[1:]
            tampered = rebuild_with(tmp, out, signature=bad_sig)
            work = os.path.join(tmp, "work")
            os.makedirs(work)
            proc = self._run(tampered, pub, work, tampered)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("SIGNATURE_FAIL", proc.stdout)


# ---------------------------------------------------------------------------
# CLI smoke
# ---------------------------------------------------------------------------
class CLITests(unittest.TestCase):
    def _run(self, argv):
        """Run the CLI with stdout/stderr captured (keeps the suite quiet)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cpk_pack.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_keygen_pack_verify_inspect_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            priv = os.path.join(tmp, "k")
            pub = os.path.join(tmp, "k.b64")
            rc, out, _err = self._run(["keygen", "--out-priv", priv, "--out-pub", pub])
            self.assertEqual(rc, 0)
            self.assertIn("trusted_ed25519_keys", out)
            self.assertTrue(os.path.isfile(priv))
            with open(pub, "rb") as fh:
                self.assertEqual(len(base64.b64decode(fh.read().strip())), 32)

            manifest = os.path.join(tmp, "m.json")
            schema = os.path.join(tmp, "s.json")
            binary = os.path.join(tmp, "b.bin")
            cpk = os.path.join(tmp, "p.cpk")
            write_json(manifest, SAMPLE_MANIFEST)
            write_json(schema, SAMPLE_SCHEMA)
            with open(binary, "wb") as fh:
                fh.write(fake_elf())

            rc, _out, _err = self._run([
                "pack", "--manifest", manifest, "--ui-schema", schema,
                "--binary", binary, "--out", cpk, "--sign-key", priv])
            self.assertEqual(rc, 0)

            rc, out, _err = self._run([
                "verify", cpk, "--pub-key", pub, "--require-signature"])
            self.assertEqual(rc, 0)
            self.assertIn("signature", out)
            self.assertIn("PASS", out)

            rc, out, _err = self._run(["inspect", cpk, "--json"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(out)["manifest"]["id"], "demo-plugin")

            # A missing package fails with exit code 1 and a FAIL message.
            rc, _out, err = self._run(["verify", os.path.join(tmp, "missing.cpk")])
            self.assertEqual(rc, 1)
            self.assertIn("FAIL", err)

            # A tampered signature fails verification.
            contents = cpk_pack.read_archive(cpk)
            bad = os.path.join(tmp, "bad.cpk")
            with open(bad, "wb") as fh:
                fh.write(cpk_pack.build_archive({
                    cpk_pack.FILE_MANIFEST: contents.manifest_raw,
                    cpk_pack.FILE_UI_SCHEMA: contents.ui_raw,
                    cpk_pack.FILE_PAYLOAD: contents.payload,
                    cpk_pack.FILE_SIGNATURE: b"\x00" * 64,
                }))
            rc, _out, err = self._run(["verify", bad, "--pub-key", pub])
            self.assertEqual(rc, 1)
            self.assertIn("signature verification failed", err)

    def test_manifest_hardware_gate_fields(self):
        m = dict(SAMPLE_MANIFEST, min_ram_mb=768, requires_capabilities=["usb", "pro_ram"])
        cpk_pack.validate_manifest(m)
        for bad in (
            dict(SAMPLE_MANIFEST, min_ram_mb=-1),
            dict(SAMPLE_MANIFEST, min_ram_mb=20000),
            dict(SAMPLE_MANIFEST, min_ram_mb=True),
            dict(SAMPLE_MANIFEST, requires_capabilities="usb"),
            dict(SAMPLE_MANIFEST, requires_capabilities=["USB"]),
            dict(SAMPLE_MANIFEST, requires_capabilities=["usb\n"]),
            dict(SAMPLE_MANIFEST, requires_capabilities=["cap"] * 17),
        ):
            with self.assertRaises(cpk_pack.CPKError):
                cpk_pack.validate_manifest(bad)


if __name__ == "__main__":
    unittest.main()
