#!/usr/bin/env python3
"""100% offline regression test for tools/multicall_box/build_box.py using synthetic stub applets."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_box  # noqa: E402


class TestMulticallBox(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="test-multicall-box-"))
        self.plugins_dir = self.tmp / "repos"
        self._write_stub_plugin("zteplus-plugin-ddns", "ddns", "ddns-stub")
        self._write_stub_plugin("zteplus-plugin-home-dns", "home-dns", "homedns-stub")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write_stub_plugin(self, repo: str, cmd_sub: str, banner: str) -> None:
        d = self.plugins_dir / repo / "cmd" / cmd_sub
        d.mkdir(parents=True)
        (self.plugins_dir / repo / "go.mod").write_text(f"module {repo}\n\ngo 1.24\n", encoding="utf-8")
        (d / "main.go").write_text(
            f"""package main

import (
\t"flag"
\t"fmt"
)

func main() {{
\tmsg := flag.String("msg", "ok", "greeting")
\tflag.Parse()
\tfmt.Printf("{banner}:%s\\n", *msg)
}}
""",
            encoding="utf-8",
        )

    def test_parse_applets_and_presets(self) -> None:
        self.assertEqual([a.name for a in build_box.parse_applets("stdlib-5")], build_box.PRESETS["stdlib-5"])
        self.assertEqual([a.name for a in build_box.parse_applets("ddns,home-dns,ddns")], ["ddns", "home-dns"])
        with self.assertRaises(ValueError):
            build_box.parse_applets("nonexistent-applet")

    def test_generate_build_and_dispatch_offline(self) -> None:
        specs = build_box.parse_applets("ddns,home-dns")
        mod_dir = self.tmp / "box-mod"
        build_box.generate_box_module(mod_dir, self.plugins_dir, specs)

        # Build subset (ddns only) to verify build-tag selection excludes home-dns.
        bin_one = build_box.build_box(mod_dir, [specs[0]], self.tmp / "box-one", arch="host", offline=True)
        listed_one = subprocess.check_output([str(bin_one), "--list"], text=True).strip().splitlines()
        self.assertEqual(listed_one, ["ddns"])
        self.assertEqual(subprocess.run([str(bin_one), "--has", "ddns"]).returncode, 0)
        self.assertNotEqual(subprocess.run([str(bin_one), "--has", "home-dns"]).returncode, 0)

        # Build full 2-applet combo and test subcommand, symlink argv[0], flags, and thin-shim delegation.
        bin_both = build_box.build_box(mod_dir, specs, self.tmp / "box-both", arch="host", offline=True)
        listed = subprocess.check_output([str(bin_both), "--list"], text=True).strip().splitlines()
        self.assertEqual(listed, ["ddns", "home-dns"])

        out_sub = subprocess.check_output([str(bin_both), "ddns", "-msg", "hello"], text=True).strip()
        self.assertEqual(out_sub, "ddns-stub:hello")

        sym_dir = self.tmp / "symlinks"
        subprocess.run([str(bin_both), "--install", str(sym_dir)], check=True)
        out_sym = subprocess.check_output([str(sym_dir / "home-dns"), "-msg", "via-symlink"], text=True).strip()
        self.assertEqual(out_sym, "homedns-stub:via-symlink")

        # Verify generated thin shim delegates cleanly to RPKG_SHARED_BOX.
        shims_dir = self.tmp / "shims"
        build_box.emit_thin_shims(shims_dir, specs)
        shim_script = shims_dir / "ddns" / "bin" / "run.sh"
        subprocess.run(["sh", "-n", str(shim_script)], check=True)
        out_shim = subprocess.check_output(
            ["sh", str(shim_script), "-msg", "via-shim"],
            env={"PATH": "/usr/bin:/bin", "RPKG_SHARED_BOX": str(bin_both)},
            text=True,
        ).strip()
        self.assertEqual(out_shim, "ddns-stub:via-shim")


if __name__ == "__main__":
    unittest.main()
