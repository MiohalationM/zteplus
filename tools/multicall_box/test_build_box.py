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
        self.assertEqual(len(build_box.OFFICIAL_APPLETS), 10)
        self.assertEqual([a.name for a in build_box.parse_applets("stdlib-5")], build_box.PRESETS["stdlib-5"])
        self.assertEqual([a.name for a in build_box.parse_applets("stdlib-6")], build_box.PRESETS["stdlib-6"])
        self.assertEqual([a.name for a in build_box.parse_applets("stdlib-7")], build_box.PRESETS["stdlib-7"])
        self.assertIn("ssh-tunnel", build_box.PRESETS["all"])
        self.assertIn("mcast-relay", build_box.PRESETS["all"])
        self.assertIn("runtime", build_box.PRESETS["all"])
        self.assertIn("mcast-relay", build_box.PRESETS["stdlib-7"])
        self.assertEqual(len(build_box.PRESETS["all"]), 10)
        for preset in ("stdlib-5", "stdlib-6", "stdlib-7"):
            self.assertNotIn("ssh-tunnel", build_box.PRESETS[preset])
            self.assertNotIn("runtime", build_box.PRESETS[preset])
            self.assertTrue(all(build_box.APPLET_BY_NAME[n].pure_stdlib for n in build_box.PRESETS[preset]))
        rt_spec = build_box.APPLET_BY_NAME["runtime"]
        self.assertTrue(rt_spec.multi_register)
        self.assertFalse(rt_spec.pure_stdlib)
        self.assertEqual(rt_spec.repo, "zteplus-plugin-box")
        ssh_spec = build_box.APPLET_BY_NAME["ssh-tunnel"]
        self.assertEqual(ssh_spec.pkg, "sshtunnel")
        self.assertEqual(ssh_spec.repo, "zteplus-plugin-ssh-tunnel")
        self.assertEqual(ssh_spec.cmd_subdir, "ssh-tunnel")
        self.assertEqual(ssh_spec.tag, "applet_ssh_tunnel")
        self.assertFalse(ssh_spec.pure_stdlib)
        self.assertEqual(ssh_spec.web_port, 0)
        self.assertEqual(ssh_spec.status_path, "/api/health")
        self.assertEqual([a.name for a in build_box.parse_applets("ddns,home-dns,ddns")], ["ddns", "home-dns"])
        with self.assertRaises(ValueError):
            build_box.parse_applets("nonexistent-applet")

    def test_multi_register_runtime_applet(self) -> None:
        rt = build_box.APPLET_BY_NAME["runtime"]
        repo = self.plugins_dir / rt.repo
        (repo / "applet").mkdir(parents=True)
        (repo / "go.mod").write_text(f"module {rt.repo}\n\ngo 1.24\n", encoding="utf-8")
        (repo / "applet" / "rt.go").write_text(
            """package applet

import "fmt"

func Main() { fmt.Println("rt:main") }

func Register(m map[string]func()) {
\tm["lua"] = func() { fmt.Println("rt:lua") }
\tm["fetch"] = func() { fmt.Println("rt:fetch") }
\tm["runtime"] = Main
}
""",
            encoding="utf-8",
        )
        mod = self.tmp / "rt-box"
        build_box.generate_box_module(mod, self.plugins_dir, [rt])
        binary = build_box.build_box(mod, [rt], self.tmp / "rt-bin", arch="host", offline=True)
        subprocess.run([str(binary), "--has", "lua"], check=True)
        subprocess.run([str(binary), "--has", "fetch"], check=True)
        self.assertEqual(subprocess.check_output([str(binary), "lua"], text=True).strip(), "rt:lua")
        self.assertEqual(subprocess.check_output([str(binary), "fetch"], text=True).strip(), "rt:fetch")

    def test_official_multicast_applet(self) -> None:
        specs = build_box.parse_applets("all")
        relay = build_box.APPLET_BY_NAME["mcast-relay"]
        self.assertIn(relay, specs)
        self.assertEqual((relay.name, relay.repo, relay.web_port, relay.status_path), ("mcast-relay", "zteplus-plugin-mcast-relay", 0, "/health"))
        self.assertTrue(relay.pure_stdlib)
        self._write_stub_plugin(relay.repo, relay.cmd_subdir, "relay")
        mod = self.tmp / "relay-box"
        build_box.generate_box_module(mod, self.plugins_dir, [relay])
        binary = build_box.build_box(mod, [relay], self.tmp / "box", arch="host", offline=True)
        subprocess.run([binary, "--has", "mcast-relay"], check=True)
        self.assertEqual(subprocess.check_output([binary, "mcast-relay"], text=True).strip(), "relay:ok")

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

        notice = (Path(__file__).resolve().parents[2] / "THIRD_PARTY_NOTICES.md").read_bytes()
        for runtime_id in ("zteplus-box", "zteplus-runtime"):
            with self.subTest(runtime_id=runtime_id):
                out_rpkg = self.tmp / f"{runtime_id}-2.1.0-arm64.rpkg"
                build_box.pack_runtime_rpkg(fake_bin, out_rpkg, runtime_id=runtime_id)
                report = verify_rpkg.verify_files(out_rpkg)
                self.assertEqual(report["id"], runtime_id)
                self.assertEqual(report["version"], "2.1.0")
                self.assertEqual(report["arch"], "arm64")
                self.assertEqual(report["kind"], "runtime")
                license_path = "THIRD_PARTY_LICENSES.txt"
                self.assertEqual(report["files"], [license_path, f"bin/{runtime_id}.xz", "manifest.json"])
                with tarfile.open(out_rpkg, mode="r:gz") as tf:
                    manifest = json.loads(tf.extractfile("manifest.json").read())
                    self.assertEqual(tf.extractfile(license_path).read(), notice)
                self.assertIn(license_path, manifest["files"])
                self.assertEqual(manifest["entry"], f"bin/{runtime_id}")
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

        # Non-pure-stdlib official applets (wg-panel, ssh-tunnel) must be rejected.
        for non_stdlib_name in ("wg-panel", "ssh-tunnel"):
            with self.subTest(applet=non_stdlib_name), self.assertRaises(ValueError):
                build_box.generate_compact_host_module(
                    self.tmp / f"compact-reject-{non_stdlib_name}",
                    host_src,
                    self.plugins_dir,
                    build_box.parse_applets(non_stdlib_name),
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

    def test_h10_refuses_unmarked_dir_and_overlapping_paths(self) -> None:
        specs = build_box.parse_applets("ddns")
        unmarked = self.tmp / "user-data"
        unmarked.mkdir()
        keep = unmarked / "important.txt"
        keep.write_text("do-not-delete", encoding="utf-8")

        # H10: refuse to delete an existing non-empty directory without marker.
        with self.assertRaises(ValueError):
            build_box.generate_box_module(unmarked, self.plugins_dir, specs)
        self.assertTrue(keep.exists())
        self.assertEqual(keep.read_text(encoding="utf-8"), "do-not-delete")

        # H10: refuse to overwrite or overlap plugins-dir (parent, equal, or child).
        for bad_target in (self.plugins_dir, self.plugins_dir.parent, self.plugins_dir / "nested-out"):
            with self.subTest(bad_target=bad_target), self.assertRaises(ValueError):
                build_box.generate_box_module(bad_target, self.plugins_dir, specs)

        # CLI also rejects --out / --pack-rpkg overlapping --plugins-dir.
        with self.assertRaises(ValueError):
            build_box.main([
                "--plugins-dir", str(self.plugins_dir),
                "--applets", "ddns",
                "--arch", "arm64",
                "--out", str(self.plugins_dir / "bad-out"),
            ])

    def test_l3_relative_out_and_l4_pack_rpkg_arch_guard(self) -> None:
        # L4: pack_runtime_rpkg rejects amd64, host, and any (never downgrades to "any").
        fake_bin = self.tmp / "fake-box"
        fake_elf = bytearray(64)
        fake_elf[0:4] = b"\x7fELF"
        fake_elf[4] = 2
        struct.pack_into("<H", fake_elf, 18, 183)
        fake_bin.write_bytes(bytes(fake_elf))
        for bad_arch in ("amd64", "host", "any"):
            with self.subTest(bad_arch=bad_arch), self.assertRaises(ValueError):
                build_box.pack_runtime_rpkg(fake_bin, self.tmp / f"bad-{bad_arch}.rpkg", arch=bad_arch)

        # L4: CLI rejects --pack-rpkg with --arch amd64 or --arch host.
        for bad_arch in ("amd64", "host"):
            with self.subTest(cli_bad_arch=bad_arch), self.assertRaises(SystemExit):
                build_box.main([
                    "--plugins-dir", str(self.plugins_dir),
                    "--applets", "ddns",
                    "--arch", bad_arch,
                    "--pack-rpkg", str(self.tmp / f"cli-bad-{bad_arch}.rpkg"),
                ])

        # L3 + L4: relative --out and --pack-rpkg resolve correctly before cwd changes for `go build`.
        caller_cwd = self.tmp / "caller"
        caller_cwd.mkdir()
        script_path = Path(__file__).resolve().parent / "build_box.py"
        res = subprocess.run(
            [
                sys.executable, str(script_path),
                "--plugins-dir", str(self.plugins_dir),
                "--applets", "ddns",
                "--arch", "arm64",
                "--out", "rel-out/zteplus-box-arm64",
                "--pack-rpkg", "rel-out/zteplus-box.rpkg",
            ],
            cwd=caller_cwd,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rel_bin = caller_cwd / "rel-out" / "zteplus-box-arm64"
        rel_rpkg = caller_cwd / "rel-out" / "zteplus-box.rpkg"
        self.assertTrue(rel_bin.is_file())
        self.assertTrue(rel_rpkg.is_file())
        report = verify_rpkg.verify_files(rel_rpkg)
        self.assertEqual(report["arch"], "arm64")
        self.assertEqual(report["kind"], "runtime")

    def test_exported_applet_directory_layout_box_and_compact(self) -> None:
        # Stub repo using exported applet/ package (package applet + func Main()) with NO cmd/ subdir.
        repo = self.tmp / "applet-repos" / "zteplus-plugin-lan-speed"
        applet_dir = repo / "applet"
        applet_dir.mkdir(parents=True)
        (repo / "go.mod").write_text("module zteplus-plugin-lan-speed\n\ngo 1.24\n", encoding="utf-8")
        (applet_dir / "main.go").write_text(
            """package applet

import (
\t"flag"
\t"fmt"
)

func Main() {
\tmsg := flag.String("msg", "ok", "greeting")
\tflag.Parse()
\tfmt.Printf("applet-layout:%s\\n", *msg)
}
""",
            encoding="utf-8",
        )
        # *_test.go must be skipped when copying applet/.
        (applet_dir / "main_test.go").write_text("package applet\nfunc broken() { INVALID }\n", encoding="utf-8")

        specs = build_box.parse_applets("lan-speed")
        self.assertEqual(build_box.resolve_repo_dir(repo.parent, specs[0]), repo)

        mod_dir = self.tmp / "applet-box-mod"
        build_box.generate_box_module(mod_dir, repo.parent, specs)
        self.assertFalse((mod_dir / "applets" / "lanspeed" / "main_test.go").exists())
        rewritten = (mod_dir / "applets" / "lanspeed" / "main.go").read_text(encoding="utf-8")
        self.assertIn("package lanspeed", rewritten)
        self.assertIn("func Main()", rewritten)

        box_bin = build_box.build_box(mod_dir, specs, self.tmp / "applet-box", arch="host", offline=True)
        self.assertEqual(
            subprocess.check_output([str(box_bin), "lan-speed", "-msg", "works"], text=True).strip(),
            "applet-layout:works",
        )

        # Compact host mode also supports applet/ repos cleanly.
        host_src = self.tmp / "applet-compact-host-src"
        host_src.mkdir()
        (host_src / "go.mod").write_text("module zteplus\n\ngo 1.24\n", encoding="utf-8")
        repo_root = Path(__file__).resolve().parent.parent.parent
        shutil.copy2(repo_root / "src" / "zteplus" / "builtin_box.go", host_src / "builtin_box.go")
        (host_src / "main.go").write_text(
            """package main

import (
\t"os"
)

func main() {
\tif handled, code := maybeDispatchBuiltinApplet(os.Args, os.Stdout, os.Stderr); handled {
\t\tos.Exit(code)
\t}
}
""",
            encoding="utf-8",
        )
        compact_dir = self.tmp / "applet-compact-out"
        build_box.generate_compact_host_module(compact_dir, host_src, repo.parent, specs)
        self.assertFalse((compact_dir / "applets" / "lanspeed" / "main_test.go").exists())
        compact_bin = build_box.build_compact_host(compact_dir, self.tmp / "applet-compact", arch="host", offline=True)
        self.assertEqual(
            subprocess.check_output([str(compact_bin), "--applet", "lan-speed", "-msg", "compact"], text=True).strip(),
            "applet-layout:compact",
        )

    def test_compact_host_ldflags_version_stamp(self) -> None:
        host_src = self.tmp / "ver-host-src"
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

var (
\tbuildVersion = "2.0.0"
\tbuildCommit  = "unset"
)

func main() {
\tif handled, code := maybeDispatchBuiltinApplet(os.Args, os.Stdout, os.Stderr); handled {
\t\tos.Exit(code)
\t}
\tif len(os.Args) > 1 && os.Args[1] == "--version" {
\t\tfmt.Printf("zteplus %s (%s)\\n", buildVersion, buildCommit)
\t\treturn
\t}
\tfmt.Println("ok")
}
""",
            encoding="utf-8",
        )
        out_bin = self.tmp / "zteplus-compact-ver"
        rc = build_box.main([
            "--compact-host-src", str(host_src),
            "--plugins-dir", str(self.plugins_dir),
            "--applets", "ddns",
            "--arch", "host",
            "--version", "2.1.0",
            "--out", str(out_bin),
        ])
        self.assertEqual(rc, 0)
        ver_out = subprocess.check_output([str(out_bin), "--version"], text=True).strip()
        self.assertIn("2.1.0", ver_out)
        self.assertNotIn("2.0.0", ver_out)

    def _write_non_stdlib_stub(
        self,
        repo: str,
        cmd_sub: str,
        banner: str,
        go_mod: str,
        go_sum: str | None = None,
        root: Path | None = None,
    ) -> Path:
        base = root or self.plugins_dir
        repo_dir = base / repo
        d = repo_dir / "cmd" / cmd_sub
        d.mkdir(parents=True, exist_ok=True)
        (repo_dir / "go.mod").write_text(go_mod, encoding="utf-8")
        if go_sum is not None:
            (repo_dir / "go.sum").write_text(go_sum, encoding="utf-8")
        (d / "main.go").write_text(
            f'package main\n\nimport "fmt"\n\nfunc main() {{ fmt.Println("{banner}") }}\n',
            encoding="utf-8",
        )
        return repo_dir

    def test_generate_box_module_ssh_tunnel_without_wg_panel(self) -> None:
        ssh_mod = (
            "module zteplus-plugin-ssh-tunnel\n\n"
            "go 1.26.0\n\n"
            "require (\n"
            "\tgolang.org/x/crypto v0.62.0\n"
            "\trsc.io/qr v0.2.0\n"
            ")\n\n"
            "require golang.org/x/sys v0.51.0 // indirect\n"
        )
        ssh_sum = (
            "golang.org/x/crypto v0.62.0 h1:aaa=\n"
            "golang.org/x/crypto v0.62.0/go.mod h1:bbb=\n"
            "golang.org/x/sys v0.51.0 h1:ccc=\n"
            "golang.org/x/sys v0.51.0/go.mod h1:ddd=\n"
            "rsc.io/qr v0.2.0 h1:eee=\n"
            "rsc.io/qr v0.2.0/go.mod h1:fff=\n"
        )
        # Ensure zteplus-plugin-wireguard does NOT exist in self.plugins_dir.
        self.assertFalse((self.plugins_dir / "zteplus-plugin-wireguard").exists())
        self._write_non_stdlib_stub("zteplus-plugin-ssh-tunnel", "ssh-tunnel", "ssh-tunnel-stub", ssh_mod, ssh_sum)

        specs = build_box.parse_applets("ddns,ssh-tunnel")
        mod_dir = self.tmp / "ssh-only-box"
        build_box.generate_box_module(mod_dir, self.plugins_dir, specs)

        got_mod = (mod_dir / "go.mod").read_text(encoding="utf-8")
        self.assertTrue(got_mod.startswith("module zteplus-box\n"))
        self.assertIn("go 1.26.0", got_mod)
        self.assertIn("golang.org/x/crypto v0.62.0", got_mod)
        self.assertIn("rsc.io/qr v0.2.0", got_mod)
        self.assertIn("golang.org/x/sys v0.51.0 // indirect", got_mod)
        self.assertEqual((mod_dir / "go.sum").read_text(encoding="utf-8"), ssh_sum)

        reg_text = (mod_dir / "cmd" / "zteplus-box" / "reg_sshtunnel.go").read_text(encoding="utf-8")
        self.assertIn("//go:build applet_ssh_tunnel || all_applets", reg_text)
        self.assertIn('register("ssh-tunnel", sshtunnel.Main)', reg_text)

        # Thin shim for web_port=0 (Unix socket) plugin generates cleanly with no ":0" endpoint.
        shims_dir = self.tmp / "ssh-shims"
        build_box.emit_thin_shims(shims_dir, [build_box.APPLET_BY_NAME["ssh-tunnel"]])
        shim_script = shims_dir / "ssh-tunnel" / "bin" / "run.sh"
        subprocess.run(["sh", "-n", str(shim_script)], check=True)
        shim_text = shim_script.read_text(encoding="utf-8")
        self.assertIn("ssh-tunnel", shim_text)
        self.assertNotIn(":0", shim_text)

    def test_generate_box_module_merges_wg_and_ssh_tunnel(self) -> None:
        wg_mod = (
            "module zteplus-plugin-wireguard\n\n"
            "go 1.24.2\n\n"
            "require (\n"
            "\tgolang.org/x/crypto v0.62.0\n"
            "\tgolang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee\n"
            "\trsc.io/qr v0.2.0\n"
            ")\n\n"
            "require (\n"
            "\tgolang.org/x/net v0.65.0 // indirect\n"
            "\tgolang.org/x/sys v0.51.0 // indirect\n"
            "\tgolang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect\n"
            ")\n"
        )
        wg_sum = (
            "golang.org/x/crypto v0.62.0 h1:aaa=\n"
            "golang.org/x/crypto v0.62.0/go.mod h1:bbb=\n"
            "golang.org/x/net v0.65.0 h1:nnn=\n"
            "golang.org/x/sys v0.51.0 h1:ccc=\n"
            "golang.org/x/sys v0.51.0/go.mod h1:ddd=\n"
            "golang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee h1:www=\n"
            "rsc.io/qr v0.2.0 h1:eee=\n"
            "rsc.io/qr v0.2.0/go.mod h1:fff=\n"
        )
        ssh_mod = (
            "module zteplus-plugin-ssh-tunnel\n\n"
            "go 1.26.0\n\n"
            "require (\n"
            "\tgolang.org/x/crypto v0.62.0\n"
            "\trsc.io/qr v0.2.0 // indirect\n"
            ")\n\n"
            "require golang.org/x/sys v0.50.0 // indirect\n"
        )
        ssh_sum = (
            "rsc.io/qr v0.2.0 h1:eee=\n"
            "golang.org/x/crypto v0.62.0 h1:aaa=\n"
            "golang.org/x/sys v0.50.0 h1:old=\n"
        )
        self._write_non_stdlib_stub("zteplus-plugin-wireguard", "wg-panel", "wg-stub", wg_mod, wg_sum)
        self._write_non_stdlib_stub("zteplus-plugin-ssh-tunnel", "ssh-tunnel", "ssh-stub", ssh_mod, ssh_sum)

        specs = build_box.parse_applets("wg-panel,ssh-tunnel")
        mod_dir = self.tmp / "merged-box"
        build_box.generate_box_module(mod_dir, self.plugins_dir, specs)

        merged_mod = (mod_dir / "go.mod").read_text(encoding="utf-8")
        self.assertEqual(
            merged_mod,
            "module zteplus-box\n\n"
            "go 1.26.0\n\n"
            "require (\n"
            "\tgolang.org/x/crypto v0.62.0\n"
            "\tgolang.zx2c4.com/wireguard v0.0.0-20261024220952-b3bc704ef0ee\n"
            "\trsc.io/qr v0.2.0\n"
            ")\n\n"
            "require (\n"
            "\tgolang.org/x/net v0.65.0 // indirect\n"
            "\tgolang.org/x/sys v0.51.0 // indirect\n"
            "\tgolang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2 // indirect\n"
            ")\n",
        )

        merged_sum_lines = (mod_dir / "go.sum").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(merged_sum_lines), len(set(merged_sum_lines)))
        self.assertEqual(len(merged_sum_lines), 9)
        self.assertEqual(merged_sum_lines, sorted(merged_sum_lines))
        self.assertLess(
            merged_sum_lines.index("golang.org/x/crypto v0.62.0 h1:aaa="),
            merged_sum_lines.index("golang.org/x/crypto v0.62.0/go.mod h1:bbb="),
        )

    def test_merge_gomod_and_gosum_edge_cases(self) -> None:
        # Go version comparison handles patch numeric ordering (1.24.10 > 1.24.2).
        r1 = self._write_non_stdlib_stub(
            "repo-a", "a", "a",
            "module a\n\ngo 1.24.2\n\nrequire example.com/pkg v1.0.0-alpha.2\n",
            root=self.tmp / "edge-ok",
        )
        r2 = self._write_non_stdlib_stub(
            "repo-b", "b", "b",
            "module b\n\ngo 1.24.10\n\nrequire example.com/pkg v1.0.0-alpha.10 // indirect\n",
            root=self.tmp / "edge-ok",
        )
        merged = build_box._merge_go_mods([r1, r2], "zteplus-box")
        self.assertIn("go 1.24.10\n", merged)
        self.assertIn("\texample.com/pkg v1.0.0-alpha.10\n", merged)
        self.assertNotIn("// indirect", merged)

        # Verify prerelease symmetry and release > prerelease in both input orders.
        merged_rev = build_box._merge_go_mods([r2, r1], "zteplus-box")
        self.assertIn("\texample.com/pkg v1.0.0-alpha.10\n", merged_rev)
        self.assertNotIn("// indirect", merged_rev)

        for label, req_a, req_b, want in (
            ("pre-then-rel", "example.com/pkg v1.0.0-rc.1", "example.com/pkg v1.0.0", "example.com/pkg v1.0.0"),
            ("rel-then-pre", "example.com/pkg v1.0.0", "example.com/pkg v1.0.0-rc.1", "example.com/pkg v1.0.0"),
        ):
            with self.subTest(case=label):
                case_root = self.tmp / f"edge-{label}"
                a = self._write_non_stdlib_stub("a", "a", "a", f"module a\n\ngo 1.24\n\nrequire {req_a}\n", root=case_root)
                b = self._write_non_stdlib_stub("b", "b", "b", f"module b\n\ngo 1.24\n\nrequire {req_b}\n", root=case_root)
                self.assertIn(f"\t{want}\n", build_box._merge_go_mods([a, b], "zteplus-box"))

        # Incompatible major/mode/non-semver mismatches and unsupported directives must error.
        bad_cases = [
            ("major-mismatch", "example.com/pkg v0.1.0", "example.com/pkg v1.0.0"),
            ("incompatible-flag", "example.com/pkg v2.0.0", "example.com/pkg v2.0.0+incompatible"),
            ("cross-major-incompat", "example.com/pkg v1.0.0", "example.com/pkg v2.0.0+incompatible"),
            ("non-semver", "example.com/pkg v1.0.0+build1", "example.com/pkg v1.0.0+build2"),
        ]
        for label, req_a, req_b in bad_cases:
            with self.subTest(case=label):
                case_root = self.tmp / f"edge-{label}"
                a = self._write_non_stdlib_stub("a", "a", "a", f"module a\n\ngo 1.24\n\nrequire {req_a}\n", root=case_root)
                b = self._write_non_stdlib_stub("b", "b", "b", f"module b\n\ngo 1.24\n\nrequire {req_b}\n", root=case_root)
                with self.assertRaises(ValueError):
                    build_box._merge_go_mods([a, b], "zteplus-box")

        rep_root = self.tmp / "edge-replace"
        ra = self._write_non_stdlib_stub("a", "a", "a", "module a\n\ngo 1.24\n\nreplace x => y v1.0.0\n", root=rep_root)
        rb = self._write_non_stdlib_stub("b", "b", "b", "module b\n\ngo 1.24\n", root=rep_root)
        with self.assertRaises(ValueError):
            build_box._merge_go_mods([ra, rb], "zteplus-box")

        # Conflicting go.sum checksum for identical (module, version) must error.
        sum_root = self.tmp / "edge-gosum"
        sa = self._write_non_stdlib_stub("a", "a", "a", "module a\n\ngo 1.24\n", "example.com/p v1.0.0 h1:aaa=\n", root=sum_root)
        sb = self._write_non_stdlib_stub("b", "b", "b", "module b\n\ngo 1.24\n", "example.com/p v1.0.0 h1:bbb=\n", root=sum_root)
        with self.assertRaises(ValueError):
            build_box._merge_go_sums([sa, sb])


if __name__ == "__main__":
    unittest.main()
