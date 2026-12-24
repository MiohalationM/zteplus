"""Unit tests for the offline Python RPKG v1 verifier (no Go compiler required)."""
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import verify_rpkg as verifier
else:
    import verify_rpkg as verifier


def _arm64_elf() -> bytes:
    blob = bytearray(64)
    blob[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", blob, 16, 2, 183, 1)
    return bytes(blob)


def _make_rpkg(entries: dict[str, bytes], *, compress: str = "gz") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755 if name.startswith("bin/") else 0o644
            tf.addfile(info, io.BytesIO(data))
    raw = buf.getvalue()
    if compress == "gz":
        return gzip.compress(raw)
    return raw


class VerifyRpkgTests(unittest.TestCase):
    def test_accepts_unsigned_service_and_page_packages(self):
        manifest = {
            "format": 1,
            "id": "demo-svc",
            "name": "Demo Service",
            "version": "1.0.0",
            "arch": "arm64",
            "kind": "service",
            "entry": "bin/main",
        }
        pkg = _make_rpkg({
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "bin/main": _arm64_elf(),
        })
        rep = verifier.verify_package(pkg)
        self.assertEqual(rep["id"], "demo-svc")
        self.assertEqual(rep["arch"], "arm64")
        self.assertEqual(rep["signature_status"], "unsigned")

        page = _make_rpkg({
            "manifest.json": json.dumps({
                "format": 1,
                "id": "demo-page",
                "name": "Demo Page",
                "version": "1.0.0",
                "arch": "any",
                "kind": "page",
                "web_ui": {"static_dir": "assets"},
            }).encode("utf-8"),
            "assets/index.html": b"<h1>ok</h1>",
        }, compress="none")
        rep2 = verifier.verify_package(page)
        self.assertEqual(rep2["kind"], "page")
        self.assertEqual(rep2["arch"], "any")

    def test_accepts_script_entry_and_rejects_arch_mismatch(self):
        manifest = {
            "format": 1,
            "id": "demo-sh",
            "name": "Shell Demo",
            "version": "1.0.0",
            "arch": "arm64",
            "kind": "service",
            "entry": "bin/run.sh",
        }
        pkg = _make_rpkg({
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho hi\n",
        })
        self.assertEqual(verifier.verify_package(pkg)["id"], "demo-sh")

        bad_elf = bytearray(64)
        bad_elf[:7] = b"\x7fELF\x01\x01\x01"
        struct.pack_into("<HHI", bad_elf, 16, 2, 40, 1)  # armv5 ELF in arm64 manifest
        pkg_bad = _make_rpkg({
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "bin/run.sh": bytes(bad_elf),
        })
        with self.assertRaises(ValueError):
            verifier.verify_package(pkg_bad)

    def test_rejects_path_traversal_symlink_and_unprivileged_net_hook(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            ti = tarfile.TarInfo("../escape")
            ti.size = 2
            tf.addfile(ti, io.BytesIO(b"hi"))
        with self.assertRaises(ValueError):
            verifier.verify_package(buf.getvalue())

        buf2 = io.BytesIO()
        with tarfile.open(fileobj=buf2, mode="w") as tf:
            ti = tarfile.TarInfo("link")
            ti.type = tarfile.SYMTYPE
            ti.linkname = "/etc/passwd"
            tf.addfile(ti)
        with self.assertRaises(ValueError):
            verifier.verify_package(buf2.getvalue())

        pkg = _make_rpkg({
            "manifest.json": json.dumps({
                "format": 1,
                "id": "bad-hook",
                "name": "Bad Hook",
                "version": "1.0.0",
                "arch": "arm64",
                "kind": "service",
                "entry": "bin/main",
                "privileged": False,
                "network": {"net_up": "scripts/up.sh"},
            }).encode("utf-8"),
            "bin/main": _arm64_elf(),
            "scripts/up.sh": b"#!/bin/sh\n",
        })
        with self.assertRaises(ValueError):
            verifier.verify_package(pkg)

    def test_rejects_symlinks_and_nonregular_files_and_hides_paths_on_cli_failure(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            f = d / "secret-name"
            f.write_bytes(b"not-a-package")
            if os.name == "posix":
                link = d / "link"
                link.symlink_to(f)
                with self.assertRaises(ValueError):
                    verifier._read(link, 100)
            out, err = io.StringIO(), io.StringIO()
            args = ["verify_rpkg", "--in", str(f), "--pub", str(f)]
            with patch("sys.argv", args), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                self.assertEqual(verifier.main(), 1)
            self.assertEqual(out.getvalue(), "")
            self.assertIn("verification failed", err.getvalue())
            self.assertNotIn("secret-name", err.getvalue())

    def test_validates_optional_manifest_icon(self):
        base = {
            "format": 1,
            "id": "demo-icon",
            "name": "Demo Icon",
            "version": "1.0.0",
            "arch": "any",
            "kind": "service",
            "entry": "bin/run.sh",
            "icon": "assets/icon.svg",
        }
        pkg = _make_rpkg({
            "manifest.json": json.dumps(base).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho hi\n",
            "assets/icon.svg": b'<svg xmlns="http://www.w3.org/2000/svg"></svg>',
        })
        self.assertEqual(verifier.verify_package(pkg)["id"], "demo-icon")

        # Missing icon fails.
        pkg_missing = _make_rpkg({
            "manifest.json": json.dumps(base).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho hi\n",
        })
        with self.assertRaises(ValueError):
            verifier.verify_package(pkg_missing)

        # Invalid PNG magic fails.
        bad_png = dict(base, icon="icon.png")
        pkg_bad_png = _make_rpkg({
            "manifest.json": json.dumps(bad_png).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho hi\n",
            "icon.png": b"not-a-png",
        })
        with self.assertRaises(ValueError):
            verifier.verify_package(pkg_bad_png)

    def test_redirect_cidrs_requires_explicit_numeric_prefix(self):
        make_net = lambda cidrs: _make_rpkg({
            "manifest.json": json.dumps({
                "format": 1,
                "id": "demo-cidr",
                "name": "Demo CIDR",
                "version": "1.0.0",
                "arch": "any",
                "kind": "service",
                "entry": "bin/run.sh",
                "network": {"redirect_tcp_port": 12345, "redirect_cidrs": cidrs},
            }).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho hi\n",
        })
        self.assertEqual(verifier.verify_package(make_net(["10.0.0.0/8", "fd00::/8"]))["id"], "demo-cidr")
        for bad in (["10.0.0.1"], ["10.0.0.0/255.0.0.0"], ["2001:db8::1"], ["0.0.0.0/0"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                verifier.verify_package(make_net(bad))

    def test_v11_runtime_schedule_host_api_and_dynamic_ports(self):
        rt_manifest = {
            "format": 1,
            "id": "official-kit",
            "name": "Official Kit",
            "version": "1.0.0",
            "min_host_version": "2.1.0",
            "arch": "any",
            "kind": "runtime",
            "entry": "bin/kit",
        }
        pkg_rt = _make_rpkg({
            "manifest.json": json.dumps(rt_manifest).encode("utf-8"),
            "bin/kit": b"#!/bin/sh\necho kit\n",
        })
        self.assertEqual(verifier.verify_package(pkg_rt)["kind"], "runtime")

        # Chained runtime dependency must fail.
        bad_rt = dict(rt_manifest, requires_pkg={"id": "other-rt"})
        with self.assertRaises(ValueError):
            verifier.verify_package(_make_rpkg({
                "manifest.json": json.dumps(bad_rt).encode("utf-8"),
                "bin/kit": b"#!/bin/sh\necho kit\n",
            }))

        # Scheduled task with requires_pkg, host_api, and requires.
        task_manifest = {
            "format": 1,
            "id": "ddns-lite",
            "name": "DDNS Lite",
            "version": "1.0.0",
            "min_host_version": "2.1.0",
            "arch": "any",
            "kind": "task",
            "entry": "bin/run.sh",
            "schedule": "*/5 * * * *",
            "requires_pkg": {"id": "official-kit", "min_version": "1.0.0", "repo": "MiohalationM/zteplus-official-kit"},
            "requires": {"min_ram_mb": 256, "capabilities": ["usb"], "storage": "usb_preferred"},
            "host_api": ["notify", "network:read", "summary:write"],
        }
        self.assertEqual(verifier.verify_package(_make_rpkg({
            "manifest.json": json.dumps(task_manifest).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho ok\n",
        }))["kind"], "task")

        # Service with unix_socket, healthcheck, reload, and auto_dns_port.
        svc_manifest = {
            "format": 1,
            "id": "smart-svc",
            "name": "Smart Service",
            "version": "1.0.0",
            "arch": "any",
            "kind": "service",
            "entry": "bin/run.sh",
            "reload": "sighup",
            "web_ui": {"unix_socket": True, "mount": "panel"},
            "healthcheck": {"http_path": "/health", "interval_s": 30, "timeout_s": 3, "retries": 3},
            "network": {"auto_dns_port": True, "auto_redirect_tcp": True, "redirect_cidrs": ["198.18.0.0/15"]},
        }
        self.assertEqual(verifier.verify_package(_make_rpkg({
            "manifest.json": json.dumps(svc_manifest).encode("utf-8"),
            "bin/run.sh": b"#!/bin/sh\necho ok\n",
        }))["id"], "smart-svc")

        # Reject invalid host_api scope and port+auto_port clash.
        bad_scope = dict(task_manifest, host_api=["admin:all"])
        with self.assertRaises(ValueError):
            verifier.verify_package(_make_rpkg({
                "manifest.json": json.dumps(bad_scope).encode("utf-8"),
                "bin/run.sh": b"#!/bin/sh\necho ok\n",
            }))
        bad_ui = dict(svc_manifest, web_ui={"port": 9118, "auto_port": True})
        with self.assertRaises(ValueError):
            verifier.verify_package(_make_rpkg({
                "manifest.json": json.dumps(bad_ui).encode("utf-8"),
                "bin/run.sh": b"#!/bin/sh\necho ok\n",
            }))


if __name__ == "__main__":
    unittest.main()
