"""100% offline synthetic unit tests for tools/fw_archive_audit.py."""

from __future__ import annotations

import contextlib
import io
import json
import struct
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import fw_archive_audit as faa


def _make_synthetic_aarch64_elf(*, dynamic: bool = False, extra_payload: bytes = b"") -> bytes:
    """Build a minimal valid 64-bit little-endian AArch64 ELF header + program header."""
    ehdr_size = 64
    phentsize = 56
    interp_bytes = b"/lib/ld-musl-aarch64.so.1\x00"
    phnum = 1 if dynamic else 1
    e_phoff = ehdr_size
    buf = bytearray(ehdr_size + phentsize * phnum)
    # e_ident: magic, ELFCLASS64(2), ELFDATA2LSB(1), EV_CURRENT(1)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2
    buf[5] = 1
    buf[6] = 1
    struct.pack_into("<HHI", buf, 16, 2, 0xB7, 1)  # ET_EXEC, EM_AARCH64, EV_CURRENT
    struct.pack_into("<Q", buf, 32, e_phoff)
    struct.pack_into("<HHH", buf, 52, ehdr_size, phentsize, phnum)
    if dynamic:
        interp_off = len(buf)
        struct.pack_into("<IIQQQQQQ", buf, e_phoff, 3, 4, interp_off, 0, 0, len(interp_bytes), len(interp_bytes), 1)
        buf.extend(interp_bytes)
    else:
        struct.pack_into("<IIQQQQQQ", buf, e_phoff, 1, 5, 0, 0, 0, 64, 64, 4096)
    buf.extend(extra_payload)
    return bytes(buf)


def _add_tar_bytes(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mode = 0o755
    tf.addfile(ti, io.BytesIO(data))


class FirmwareArchiveAuditTests(unittest.TestCase):
    def test_parse_mtd_and_slot_detection(self) -> None:
        mtd_text = (
            "dev:    size   erasesize  name\n"
            'mtd0: 00100000 00020000 "preloader"\n'
            'mtd1: 00100000 00020000 "uboot"\n'
            'mtd6: 02d00000 00020000 "kernel0"\n'
            'mtd7: 02d00000 00020000 "kernel1"\n'
            'mtd10: 01e00000 00020000 "plugin"\n'
        )
        rows = faa.parse_mtd_table(mtd_text)
        self.assertEqual(len(rows), 5)
        self.assertEqual(faa.detect_bootloader_mtd(rows), "mtd1")
        self.assertEqual(faa.detect_active_firmware_mtd("console=ttyS0 root=/dev/mtdblock7", rows), "mtd7")
        self.assertEqual(faa.detect_active_firmware_mtd("ubi.mtd=6 rootfstype=squashfs", rows), "mtd6")
        self.assertIsNone(faa.detect_active_firmware_mtd("console=ttyS0", rows))

    def test_slot_numbering_does_not_depend_on_mtd_row_order(self) -> None:
        for first in (0, 1):
            rows = [
                {"dev": "mtd7", "name": f"kernel{first + 1}"},
                {"dev": "mtd6", "name": f"kernel{first}"},
            ]
            for token, expected in (
                ("rootslot=1", "mtd6"), ("rootslot=2", "mtd7"),
                ("boot_flag=0", "mtd6"), ("img_idx=1", "mtd7"),
                ("rootslot=1 root=/dev/mtdblock7", "mtd7"),
                ("rootslot=0", None), ("rootslot=12", None),
                ("rootslot=1 boot_flag=1", None), ("", None),
            ):
                with self.subTest(first=first, token=token):
                    self.assertEqual(faa.detect_active_firmware_mtd(token, rows), expected)
        self.assertIsNone(faa.detect_active_firmware_mtd("rootslot=1", rows[:1]))
        self.assertIsNone(faa.detect_active_firmware_mtd("rootslot=1", rows + [
            {"dev": "mtd8", "name": "rootfs1"}, {"dev": "mtd9", "name": "rootfs2"},
        ]))

    def test_board_labels(self) -> None:
        for label, board in (("type: E3710P", "e3710p"), ("type: SR7310", "sr7310"),
                             ("BoardType: SR7410", "sr7410"), ("boardtype=SR7100", "sr7100")):
            self.assertEqual(faa.parse_board_type(f"  {label}\nvid: 21\n"), board)
        self.assertIsNone(faa.parse_board_type("cputype: CPU"))
        self.assertIsNone(faa.parse_board_type("type: E3710P\nboardtype: SR7310"))

    def test_unknown_board_requires_explicit_identity_or_separate_directory(self) -> None:
        probe = "===BOARDTYPE===\nvid: 21\n===VER===\nV1.0.0.4B8.8000\n"
        args = ["pull", "--host", "fixture.invalid", "--skip-mtd", "--no-audit"]

        def stream(_base, _cmd, dst):
            return dst.write_bytes(b"fixture")

        with (
            tempfile.TemporaryDirectory() as tmp,
            mock.patch.object(faa, "_ssh_run_text", return_value=probe),
            mock.patch.object(faa, "_ssh_stream_to_file", side_effect=stream) as dump,
            contextlib.redirect_stderr(io.StringIO()) as err,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            target = Path(tmp) / "separate"
            self.assertEqual(faa.main(args), 2)
            self.assertIn("--board", err.getvalue())
            self.assertIn("--out-dir", err.getvalue())
            dump.assert_not_called()
            self.assertEqual(faa.main(args + ["--out-dir", str(target)]), 0)
            self.assertEqual(faa.main(args + ["--out-dir", str(target)]), 2)
            dump.assert_called_once()
            self.assertEqual(faa.main(args + ["--board", "TEST", "--out-dir", str(target)]), 0)
            self.assertEqual(json.loads((target / "metadata.json").read_text())["board"], "TEST")

    def test_parse_df_k_handles_wrapped_ubi_lines(self) -> None:
        df_wrapped = (
            "Filesystem           1K-blocks      Used Available Use% Mounted on\n"
            "/dev/ubi0_0\n"
            "                         30720     13468     17252  44% /Plugin\n"
        )
        self.assertEqual(faa.parse_df_k_line(df_wrapped), (13468, 17252))

    def test_audit_archive_offline_redacts_key_hints_by_default(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adir = Path(td)
            tar_path = adir / "rootfs-TEST.tar"
            with tarfile.open(tar_path, "w") as tf:
                _add_tar_bytes(
                    tf,
                    "bin/cspd",
                    _make_synthetic_aarch64_elf(
                        dynamic=True,
                        extra_payload=b"\x00TelnetCfg\x00PortControl\x00AutoUpgrade\x00SR9999Key80998010\x00",
                    ),
                )
                _add_tar_bytes(
                    tf,
                    "lxc/lxclower/bin/pluginmgr",
                    _make_synthetic_aarch64_elf(dynamic=False, extra_payload=b"\x00PluginInfo\x00"),
                )
                _add_tar_bytes(
                    tf,
                    "lxc/lxclower/bin/busybox",
                    _make_synthetic_aarch64_elf(dynamic=False, extra_payload=b"\x00BusyBox v1.35.0 (synthetic)\x00"),
                )
                _add_tar_bytes(tf, "kmodule/mt_wifi.ko", b"fake-ko")
                _add_tar_bytes(tf, "kmodule/ffe_drv.ko", b"fake-ko")
                _add_tar_bytes(tf, "kmodule/xt_REDIRECT.ko", b"fake-ko")
                _add_tar_bytes(tf, "kmodule/other_misc.ko", b"fake-ko")
                _add_tar_bytes(tf, "etc/init.d/rcS", b"#!/bin/sh\n")

            (adir / "SHA256SUMS").write_text(f"{faa.sha256_file(tar_path)}  {tar_path.name}\n", encoding="utf-8")
            (adir / "metadata.json").write_text(
                json.dumps({"board": "sr9999", "firmware_version": "TEST", "uname": "Linux 5.4 aarch64"}),
                encoding="utf-8",
            )

            rep = faa.audit_archive(adir, show_key_hints=False)
            self.assertEqual(rep.sha256_verified.get("rootfs-TEST.tar"), "OK")
            self.assertEqual(len(rep.key_binaries), 3)
            by_path = {b["path"]: b for b in rep.key_binaries}
            self.assertEqual(by_path["bin/cspd"]["machine"], "AArch64")
            self.assertFalse(by_path["bin/cspd"]["static"])
            self.assertEqual(by_path["bin/cspd"]["interp"], "/lib/ld-musl-aarch64.so.1")
            self.assertTrue(by_path["lxc/lxclower/bin/pluginmgr"]["static"])
            self.assertIn("kmodule/mt_wifi.ko", rep.kernel_modules["wifi"])
            self.assertIn("kmodule/ffe_drv.ko", rep.kernel_modules["accel"])
            self.assertIn("kmodule/xt_REDIRECT.ko", rep.kernel_modules["netfilter"])
            self.assertEqual(rep.kernel_modules["other_count"], 1)
            self.assertIn("TelnetCfg", rep.csp_markers)
            self.assertIn("AutoUpgrade", rep.csp_markers)
            self.assertTrue(any(v.startswith("BusyBox v1.35.0") for v in rep.busybox_versions))
            # Default output masks key suffix
            self.assertTrue(any("***" in h for h in rep.key_family_hints))
            self.assertFalse(any("SR9999Key80998010" in h for h in rep.key_family_hints))

            # Explicit local developer flag reveals full hint
            rep_full = faa.audit_archive(adir, show_key_hints=True)
            self.assertIn("SR9999Key80998010", rep_full.key_family_hints)

            md = faa.render_audit_markdown(rep)
            self.assertIn("bin/cspd", md)
            self.assertIn("kmodule/ffe_drv.ko", md)

    def test_diff_archives_detects_added_removed_and_critical_changes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            old_dir = Path(td) / "fw-1"
            new_dir = Path(td) / "fw-2"
            old_dir.mkdir()
            new_dir.mkdir()
            with tarfile.open(old_dir / "rootfs-1.tar", "w") as tf:
                _add_tar_bytes(tf, "bin/cspd", b"old-cspd-v1")
                _add_tar_bytes(tf, "kmodule/old.ko", b"old-ko")
                _add_tar_bytes(tf, "etc/unchanged.conf", b"same")
            with tarfile.open(new_dir / "rootfs-2.tar", "w") as tf:
                _add_tar_bytes(tf, "bin/cspd", b"new-cspd-v2-longer")
                _add_tar_bytes(tf, "kmodule/new.ko", b"new-ko")
                _add_tar_bytes(tf, "etc/unchanged.conf", b"same")

            diff = faa.diff_archives(old_dir, new_dir)
            self.assertEqual(diff["added_count"], 1)
            self.assertEqual(diff["removed_count"], 1)
            self.assertEqual(diff["changed_count"], 1)
            self.assertEqual(diff["added"], ["kmodule/new.ko"])
            self.assertEqual(diff["removed"], ["kmodule/old.ko"])
            self.assertEqual(len(diff["critical_changed"]), 1)
            self.assertEqual(diff["critical_changed"][0]["path"], "bin/cspd")

    def test_audit_matches_e_series_key_hints_and_version_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            adir = Path(td) / "fw-e2631"
            adir.mkdir()
            tar_path = adir / "rootfs-7B6.tar"
            with tarfile.open(tar_path, "w") as tf:
                _add_tar_bytes(tf, "kmodule/bin/cspd", b"QDCfg E2631Key13515211 E2631Iv13515211")
            (adir / "metadata.json").write_text(
                json.dumps({"board": "E1630", "version": "V1.0.0.7B6.8000", "uname": "Linux 4.1.25 armv7l"}),
                encoding="utf-8",
            )
            rep = faa.audit_archive(adir, show_key_hints=True)
            self.assertIn("E2631Key13515211", rep.key_family_hints)
            md = faa.render_audit_markdown(rep)
            self.assertIn("`E1630` / `V1.0.0.7B6.8000`", md)


if __name__ == "__main__":
    unittest.main()
