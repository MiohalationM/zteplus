#!/usr/bin/env python3
"""100% offline regression test for tools/multicall_box/build_box.py using synthetic stub applets."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_box  # noqa: E402

REPO_TOOLS = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_TOOLS))
import verify_rpkg  # noqa: E402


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

        # Verify generated thin shim resolves RPKG_DEP_BIN -> RPKG_SHARED_BOX -> RPKG_BUILTIN_BOX -> fallback.
        shims_dir = self.tmp / "shims"
        build_box.emit_thin_shims(shims_dir, specs)
        shim_script = shims_dir / "ddns" / "bin" / "run.sh"
        subprocess.run(["sh", "-n", str(shim_script)], check=True)

        # 1. RPKG_DEP_BIN takes priority over RPKG_SHARED_BOX and RPKG_BUILTIN_BOX.
        dep_out = subprocess.check_output(
            ["sh", str(shim_script), "-msg", "via-dep"],
            env={
                "PATH": "/usr/bin:/bin",
                "RPKG_DEP_BIN": str(bin_both),
                "RPKG_SHARED_BOX": str(bin_one),
                "RPKG_BUILTIN_BOX": "/nonexistent/builtin",
            },
            text=True,
        ).strip()
        self.assertEqual(dep_out, "ddns-stub:via-dep")

        # 2. Falls through to RPKG_SHARED_BOX when RPKG_DEP_BIN is unset or lacks the applet.
        out_shim = subprocess.check_output(
            ["sh", str(shim_script), "-msg", "via-shim"],
            env={
                "PATH": "/usr/bin:/bin",
                "RPKG_SHARED_BOX": str(bin_both),
            },
            text=True,
        ).strip()
        self.assertEqual(out_shim, "ddns-stub:via-shim")

        home_shim = shims_dir / "home-dns" / "bin" / "run.sh"
        out_fallthrough = subprocess.check_output(
            ["sh", str(home_shim), "-msg", "via-shared-fallthrough"],
            env={
                "PATH": "/usr/bin:/bin",
                "RPKG_DEP_BIN": str(bin_one),  # only has ddns
                "RPKG_SHARED_BOX": str(bin_both),  # has home-dns
            },
            text=True,
        ).strip()
        self.assertEqual(out_fallthrough, "homedns-stub:via-shared-fallthrough")

        # 3. Falls through to RPKG_BUILTIN_BOX --applet --has / --applet <name>.
        builtin_log = self.tmp / "builtin.log"
        fake_builtin = self.tmp / "fake-builtin"
        fake_builtin.write_text(
            f"""#!/bin/sh
if [ "${{1:-}}" = "--applet" ] && [ "${{2:-}}" = "--has" ] && [ "${{3:-}}" = "ddns" ]; then
  exit 0
fi
if [ "${{1:-}}" = "--applet" ] && [ "${{2:-}}" = "--has" ]; then
  exit 1
fi
if [ "${{1:-}}" = "--applet" ] && [ "${{2:-}}" = "ddns" ]; then
  shift 2
  echo "builtin:$*" > "{builtin_log}"
  exit 0
fi
exit 2
""",
            encoding="utf-8",
        )
        fake_builtin.chmod(0o755)
        subprocess.run(
            ["sh", str(shim_script), "-msg", "via-builtin"],
            env={
                "PATH": "/usr/bin:/bin",
                "RPKG_BUILTIN_BOX": str(fake_builtin),
            },
            check=True,
        )
        self.assertEqual(builtin_log.read_text(encoding="utf-8").strip(), "builtin:-msg via-builtin")

        # 4. Exits non-zero with clear message when no runtime is available.
        res_none = subprocess.run(
            ["sh", str(shim_script)],
            env={"PATH": "/usr/bin:/bin"},
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.assertNotEqual(res_none.returncode, 0)
        self.assertIn("shared runtime unavailable", res_none.stderr)

    def test_pack_runtime_rpkg_verified_by_verify_rpkg(self) -> None:
        # Synthetic minimal ARM64 little-endian ELF64 header so verify_rpkg checks arch=arm64.
        fake_elf = bytearray(64)
        fake_elf[0:4] = b"\x7fELF"
        fake_elf[4] = 2  # ELFCLASS64
        struct.pack_into("<H", fake_elf, 18, 183)  # EM_AARCH64
        fake_bin = self.tmp / "zteplus-box-arm64"
        fake_bin.write_bytes(bytes(fake_elf))

        out_rpkg = self.tmp / "zteplus-box-2.1.0-arm64.rpkg"
        build_box.pack_runtime_rpkg(fake_bin, out_rpkg, version="2.1.0", arch="arm64")

        report = verify_rpkg.verify_files(out_rpkg)
        self.assertEqual(report["id"], "zteplus-box")
        self.assertEqual(report["version"], "2.1.0")
        self.assertEqual(report["arch"], "arm64")
        self.assertEqual(report["kind"], "runtime")
        self.assertEqual(report["files"], ["bin/zteplus-box.xz", "manifest.json"])

        # Re-open manifest directly to assert entry_mode=xz_runtime.
        with tarfile.open(out_rpkg, mode="r:gz") as tf:
            manifest = json.loads(tf.extractfile("manifest.json").read().decode("utf-8"))
        self.assertEqual(manifest["entry"], "bin/zteplus-box")
        self.assertEqual(manifest["entry_mode"], "xz_runtime")
        self.assertEqual(manifest["kind"], "runtime")

        # Invalid version is rejected.
        with self.assertRaises(ValueError):
            build_box.pack_runtime_rpkg(fake_bin, self.tmp / "bad.rpkg", version="bad/ver")

    def test_compact_host_src_generation_and_stdlib_guard(self) -> None:
        # Build a minimal synthetic host source tree mirroring src/zteplus/builtin_box.go.
        host_src = self.tmp / "synthetic-host"
        host_src.mkdir()
        (host_src / "go.mod").write_text("module zteplus\n\ngo 1.24\n", encoding="utf-8")
        repo_root = Path(__file__).resolve().parent.parent.parent
        shutil.copy2(repo_root / "src" / "zteplus" / "builtin_box.go", host_src / "builtin_box.go")
        (host_src / "main.go").write_text(
            """package main

import (
\t"fmt"
\t"os"
)

func main() {
\tif handled, code := maybeDispatchBuiltinApplet(os.Args, os.Stdout, os.Stderr); handled {
\t\tos.Exit(code)
\t}
\tfmt.Println("host-ok")
}
""",
            encoding="utf-8",
        )
        host_snapshot_before = sorted(p.relative_to(host_src).as_posix() for p in host_src.rglob("*"))

        # Non-pure-stdlib official applet (wg-panel) must be rejected.
        with self.assertRaises(ValueError):
            build_box.generate_compact_host_module(
                self.tmp / "compact-reject-wg",
                host_src,
                self.plugins_dir,
                build_box.parse_applets("wg-panel"),
            )

        # Applet whose go.mod declares a require dependency must also be rejected.
        bad_repo = self.plugins_dir / "zteplus-plugin-ddns" / "go.mod"
        orig_mod = bad_repo.read_text(encoding="utf-8")
        bad_repo.write_text("module zteplus-plugin-ddns\n\ngo 1.24\n\nrequire example.com/foo v1.0.0\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            build_box.generate_compact_host_module(
                self.tmp / "compact-reject-req",
                host_src,
                self.plugins_dir,
                build_box.parse_applets("ddns"),
            )
        bad_repo.write_text(orig_mod, encoding="utf-8")

        # Pure-stdlib subset generates builtin_applets_gen.go without mutating host_src.
        compact_dir = self.tmp / "compact-out"
        specs = build_box.parse_applets("ddns,home-dns")
        build_box.generate_compact_host_module(compact_dir, host_src, self.plugins_dir, specs)

        host_snapshot_after = sorted(p.relative_to(host_src).as_posix() for p in host_src.rglob("*"))
        self.assertEqual(host_snapshot_before, host_snapshot_after)
        self.assertFalse((host_src / "builtin_applets_gen.go").exists())

        gen_text = (compact_dir / "builtin_applets_gen.go").read_text(encoding="utf-8")
        self.assertIn('registerBuiltinApplet("ddns", ddns.Main)', gen_text)
        self.assertIn('registerBuiltinApplet("home-dns", homedns.Main)', gen_text)

        compact_bin = build_box.build_compact_host(compact_dir, self.tmp / "zteplus-compact", arch="host", offline=True)
        self.assertEqual(subprocess.check_output([str(compact_bin)], text=True).strip(), "host-ok")
        self.assertEqual(
            subprocess.check_output([str(compact_bin), "--applet", "--list"], text=True).strip().splitlines(),
            ["ddns", "home-dns"],
        )
        self.assertEqual(subprocess.run([str(compact_bin), "--applet", "--has", "ddns"]).returncode, 0)
        self.assertEqual(subprocess.run([str(compact_bin), "--applet", "--has", "missing"]).returncode, 1)
        self.assertEqual(
            subprocess.check_output([str(compact_bin), "--applet", "ddns", "-msg", "hi"], text=True).strip(),
            "ddns-stub:hi",
        )


if __name__ == "__main__":
    unittest.main()
