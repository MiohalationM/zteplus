"""Black-box Go cmd/rpkg <-> Python tools/verify_rpkg.py interoperability tests."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
GO_ROOT = ROOT / "src/zteplus"
HOME_NOTE = ROOT / "plugins/home-note"
VERIFIER = ROOT / "tools/verify_rpkg.py"

SYNTHETIC_MANIFEST = {
    "format": 1,
    "id": "demo-probe",
    "name": "Demo Probe",
    "version": "1.0.0",
    "revision": 1,
    "description": "Synthetic dual-architecture RPKG v1 interop test fixture.",
    "arch": "arm64",
    "kind": "service",
    "entry": "bin/main",
    "restart": "on_failure",
    "memory_mb": 16,
}

SYNTHETIC_SCHEMA = {
    "version": 1,
    "fields": [
        {"key": "target", "label": "Target", "type": "address", "default": "192.168.5.1"},
        {"key": "interval_s", "label": "Interval", "type": "integer", "default": 30, "min": 5, "max": 300},
    ],
}


def inert_elf(arch: str) -> bytes:
    blob = bytearray(256)
    is64 = arch == "arm64"
    blob[:7] = b"\x7fELF" + bytes([2 if is64 else 1, 1, 1])
    struct.pack_into("<HHI", blob, 16, 2, 183 if is64 else 40, 1)
    return bytes(blob)


class RpkgInteropTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (shutil.which("go") and shutil.which("xz")):
            if os.environ.get("REQUIRE_RPKG_INTEROP") == "1":
                raise RuntimeError("Go and xz are required for RPKG interop in CI")
            raise unittest.SkipTest("requires local Go and xz")
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.work = Path(tmp.name)
        cls.env = {
            "PATH": os.environ["PATH"], "HOME": tmp.name, "GOPROXY": "off",
            "GOSUMDB": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
            "GOWORK": "off", "GOENV": "off", "CGO_ENABLED": "0",
            "GOCACHE": str(cls.work / "go-cache"),
        }
        cls.rpkg = cls.work / "rpkg"
        built = subprocess.run(
            ["go", "build", "-buildvcs=false", "-trimpath", "-o", cls.rpkg, "./cmd/rpkg"],
            cwd=GO_ROOT, env=cls.env, capture_output=True, timeout=180,
        )
        if built.returncode:
            raise RuntimeError(built.stderr.decode(errors="replace"))
        for author in ("sample", "other"):
            cls.go("keygen", "-key", f"{author}.key", "-pub", f"{author}.pub")
        (cls.work / "manifest.json").write_text(json.dumps(SYNTHETIC_MANIFEST), encoding="utf-8")
        (cls.work / "ui-schema.json").write_text(json.dumps(SYNTHETIC_SCHEMA), encoding="utf-8")
        (cls.work / "arm64.bin").write_bytes(inert_elf("arm64"))
        (cls.work / "armv5.bin").write_bytes(inert_elf("armv5"))

    @classmethod
    def go(cls, *args, check=True):
        return subprocess.run(
            [cls.rpkg, *args], cwd=cls.work, env=cls.env,
            capture_output=True, timeout=30, check=check,
        )

    def py_verify(self, pkg: Path, *, pub: Path | None = None, current: Path | None = None, reject: bool = False):
        args = [sys.executable, "-I", "-B", "-S", str(VERIFIER), "--in", str(pkg)]
        if pub is not None:
            args.extend(["--pub", str(pub)])
        if current is not None:
            args.extend(["--current", str(current)])
        p = subprocess.run(args, cwd=self.work, env={"HOME": str(self.work), "PATH": ""},
                           capture_output=True, timeout=20)
        if reject:
            self.assertGreater(p.returncode, 0, "expected verifier to reject")
            self.assertNotIn(b"Traceback", p.stderr)
            return None
        self.assertEqual(p.returncode, 0, p.stderr.decode(errors="replace"))
        return json.loads(p.stdout)

    def test_signed_arm64_and_lite_xz_entry_interop(self):
        arm64_pkg = self.work / "demo-probe-arm64.rpkg"
        self.go(
            "pack", "-manifest", "manifest.json",
            "-target", "linux-arm64", "-format", "tar.gz",
            "-asset", "ui-schema.json=ui-schema.json",
            "-main", "arm64.bin", "-key", "sample.key", "-out", str(arm64_pkg),
        )
        go_rep = json.loads(self.go("verify", "-in", str(arm64_pkg), "-pub", "sample.pub").stdout)
        py_rep = self.py_verify(arm64_pkg, pub=self.work / "sample.pub")
        self.assertEqual(go_rep["package_sha256"], py_rep["package_sha256"])
        self.assertEqual(go_rep["signature_status"], "verified")
        self.assertEqual(py_rep["signature_status"], "verified")
        self.assertEqual(py_rep["arch"], "arm64")

        # Wrong public key must fail in both Go and Python.
        self.assertNotEqual(self.go("verify", "-in", str(arm64_pkg), "-pub", "other.pub", check=False).returncode, 0)
        self.py_verify(arm64_pkg, pub=self.work / "other.pub", reject=True)

        # Unsigned inspection without --pub works and marks signed_unverified.
        py_unverified = self.py_verify(arm64_pkg)
        self.assertEqual(py_unverified["signature_status"], "signed_unverified")

        # Lite tar + xz-entry package interop.
        lite_pkg = self.work / "demo-probe-armv5.rpkg"
        self.go(
            "pack", "-manifest", "manifest.json",
            "-target", "linux-armv5-soft", "-format", "tar", "-xz-entry",
            "-asset", "ui-schema.json=ui-schema.json",
            "-main", "armv5.bin", "-key", "sample.key", "-out", str(lite_pkg),
        )
        go_lite = json.loads(self.go("verify", "-in", str(lite_pkg), "-pub", "sample.pub").stdout)
        py_lite = self.py_verify(lite_pkg, pub=self.work / "sample.pub")
        self.assertEqual(go_lite["package_sha256"], py_lite["package_sha256"])
        self.assertEqual(py_lite["arch"], "armv5")
        self.assertIn("bin/main.xz", py_lite["files"])

    def test_unsigned_page_and_revision_upgrade_check(self):
        page_pkg = self.work / "home-note.rpkg"
        self.go("pack", "-dir", str(HOME_NOTE), "-out", str(page_pkg))
        py_page = self.py_verify(page_pkg)
        self.assertEqual(py_page["id"], "home-note")
        self.assertEqual(py_page["kind"], "page")
        self.assertEqual(py_page["signature_status"], "unsigned")
        self.py_verify(page_pkg, pub=self.work / "sample.pub", reject=True)

        # Revision upgrade check.
        m1 = dict(SYNTHETIC_MANIFEST, revision=1)
        m2 = dict(SYNTHETIC_MANIFEST, revision=2)
        (self.work / "m1.json").write_text(json.dumps(m1), encoding="utf-8")
        (self.work / "m2.json").write_text(json.dumps(m2), encoding="utf-8")
        p1, p2 = self.work / "v1.rpkg", self.work / "v2.rpkg"
        self.go("pack", "-manifest", "m1.json", "-main", "arm64.bin", "-key", "sample.key", "-out", str(p1))
        self.go("pack", "-manifest", "m2.json", "-main", "arm64.bin", "-key", "sample.key", "-out", str(p2))
        upgraded = self.py_verify(p2, pub=self.work / "sample.pub", current=p1)
        self.assertEqual(upgraded["previous_sha256"], hashlib.sha256(p1.read_bytes()).hexdigest())
        # Downgrade must be rejected.
        self.py_verify(p1, pub=self.work / "sample.pub", current=p2, reject=True)

    def test_redirect_cidrs_validation_interop(self):
        good = dict(SYNTHETIC_MANIFEST, network={
            "dns_port": 1056,
            "redirect_tcp_port": 7892,
            "redirect_cidrs": ["198.18.0.0/15"],
        })
        (self.work / "cidr_good.json").write_text(json.dumps(good), encoding="utf-8")
        pkg = self.work / "cidr-good.rpkg"
        self.go("pack", "-manifest", "cidr_good.json", "-main", "arm64.bin", "-key", "sample.key", "-out", str(pkg))
        go_rep = json.loads(self.go("verify", "-in", str(pkg), "-pub", "sample.pub").stdout)
        py_rep = self.py_verify(pkg, pub=self.work / "sample.pub")
        self.assertEqual(go_rep["package_sha256"], py_rep["package_sha256"])

        for idx, bad_net in enumerate([
            {"redirect_cidrs": ["198.18.0.0/15"]},
            {"redirect_tcp_port": 7892, "redirect_cidrs": ["0.0.0.0/0"]},
            {"redirect_tcp_port": 7892, "redirect_cidrs": ["not-a-cidr"]},
        ]):
            bad_manifest = dict(SYNTHETIC_MANIFEST, network=bad_net)
            mp = self.work / f"cidr_bad_{idx}.json"
            mp.write_text(json.dumps(bad_manifest), encoding="utf-8")
            self.assertNotEqual(
                self.go("pack", "-manifest", str(mp), "-main", "arm64.bin", "-out", str(self.work / f"bad_{idx}.rpkg"), check=False).returncode,
                0,
            )


if __name__ == "__main__":
    unittest.main()
