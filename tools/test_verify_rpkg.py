"""Unit tests for the offline Python RPKG v1 verifier (no Go compiler required)."""
import contextlib
import gzip
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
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
            "host_api": ["notify", "network:read", "summary:write", "plugins:read"],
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

    def test_m31_and_l2_validation_parity_rules(self):
        # 1. @every fractional, compound, and leading-plus Go durations within [30s, 7d].
        task_base = {
            "format": 1,
            "id": "sched-demo",
            "name": "Sched Demo",
            "version": "1.0.0",
            "arch": "any",
            "kind": "task",
            "entry": "bin/run.sh",
        }
        for good_sched in ("@every 30.5s", "@every 1m30s", "@every .5m", "@every 30000ms", "@every +1m", "@every 168h"):
            with self.subTest(good_sched=good_sched):
                verifier._validate_manifest(dict(task_base, schedule=good_sched))
        for bad_sched in ("@every 0", "@every 0s", "@every -1m", "@every 29.9s", "@every 5s", "@every 168h1ms", "@every 1d", "@every .s"):
            with self.subTest(bad_sched=bad_sched), self.assertRaises(ValueError):
                verifier._validate_manifest(dict(task_base, schedule=bad_sched))

        # 2. Strict boolean checks (reject "false", 1, etc. instead of truthy coercion).
        svc_base = {
            "format": 1,
            "id": "bool-demo",
            "name": "Bool Demo",
            "version": "1.0.0",
            "arch": "any",
            "kind": "service",
            "entry": "bin/run.sh",
        }
        bad_bool_manifests = [
            dict(svc_base, privileged="false"),
            dict(svc_base, requires_pkg={"id": "other-rt", "optional": "false"}),
            dict(svc_base, web_ui={"auto_port": "false"}),
            dict(svc_base, web_ui={"unix_socket": "false"}),
            dict(svc_base, network={"auto_dns_port": 1}),
            dict(svc_base, network={"auto_redirect_tcp": "false"}),
            dict(svc_base, network={"auto_redirect_udp": "true"}),
        ]
        for idx, bm in enumerate(bad_bool_manifests):
            with self.subTest(bad_bool=idx), self.assertRaises(ValueError):
                verifier._validate_manifest(bm)

        # 3. Healthcheck zeros mean defaults (Go parity); negative or out-of-range fail.
        verifier._validate_manifest(dict(svc_base, healthcheck={"interval_s": 0, "timeout_s": 0, "retries": 0}))
        for bad_hc in (
            {"interval_s": -1},
            {"interval_s": 5},
            {"timeout_s": -1},
            {"timeout_s": 20},
            {"retries": -1},
            {"retries": 11},
        ):
            with self.subTest(bad_hc=bad_hc), self.assertRaises(ValueError):
                verifier._validate_manifest(dict(svc_base, healthcheck=bad_hc))

        # 4. kind == "page" strictly requires static_dir, forbids dynamic listeners and actions (L2).
        page_base = {
            "format": 1,
            "id": "page-demo",
            "name": "Page Demo",
            "version": "1.0.0",
            "arch": "any",
            "kind": "page",
        }
        verifier._validate_manifest(dict(page_base, web_ui={"static_dir": "web"}))
        with self.assertRaises(ValueError):
            verifier._validate_manifest(dict(
                page_base,
                web_ui={"static_dir": "web"},
                actions=[{"id": "act", "label": "Act", "command": "bin/act.sh"}],
            ))
        for bad_ui in (
            {"port": 9118},
            {"static_dir": "   "},
            {"static_dir": "web", "port": 9118},
            {"static_dir": "web", "auto_port": True},
            {"static_dir": "web", "unix_socket": True},
        ):
            with self.subTest(bad_page_ui=bad_ui), self.assertRaises(ValueError):
                verifier._validate_manifest(dict(page_base, web_ui=bad_ui))

        # 5. mcp.expose_status must be a strict boolean.
        for bad_mcp in (
            {"expose_status": "true"},
            {"expose_status": 1},
            {"expose_status": "false"},
            "invalid",
        ):
            with self.subTest(bad_mcp=bad_mcp), self.assertRaises(ValueError):
                verifier._validate_manifest(dict(svc_base, mcp=bad_mcp))
        verifier._validate_manifest(dict(svc_base, mcp={"expose_status": True}))

    def test_m31_archive_file_limit_and_block_aligned_size_overflow(self):
        manifest = {
            "format": 1,
            "id": "many-files",
            "name": "Many Files",
            "version": "1.0.0",
            "arch": "any",
            "kind": "page",
            "web_ui": {"static_dir": "web"},
        }
        entries = {
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "web/index.html": b"ok",
        }
        for i in range(2047):  # total 2049 files > 2048 limit
            entries[f"web/f{i}.txt"] = b"x"
        too_many = _make_rpkg(entries, compress="none")
        with self.assertRaises(ValueError):
            verifier.verify_package(too_many)

        # 17 tiny files: logical < 200 B, 4 KiB block-aligned = 17 * 4096 = 69632 B > 65536 B cap.
        small_entries = {
            "manifest.json": json.dumps(manifest).encode("utf-8"),
            "web/index.html": b"ok",
        }
        for i in range(15):
            small_entries[f"web/s{i}.txt"] = b"1"
        aligned_pkg = _make_rpkg(small_entries, compress="none")
        with patch.object(verifier, "MAX_EXPANDED", 64 << 10):
            with self.assertRaises(ValueError):
                verifier.verify_package(aligned_pkg)

    def test_go_python_lint_parity(self):
        if not shutil.which("go"):
            if os.environ.get("REQUIRE_RPKG_INTEROP") == "1":
                raise RuntimeError("Go is required when REQUIRE_RPKG_INTEROP=1")
            self.skipTest("go toolchain unavailable")

        go_root = Path(__file__).resolve().parents[1] / "src" / "zteplus"
        cases = [
            ("every_fractional", True, {
                "format": 1, "id": "par-frac", "name": "Parity Frac", "version": "1.0.0",
                "arch": "any", "kind": "task", "entry": "bin/run.sh", "schedule": "@every 30.5s",
            }),
            ("every_negative", False, {
                "format": 1, "id": "par-neg", "name": "Parity Neg", "version": "1.0.0",
                "arch": "any", "kind": "task", "entry": "bin/run.sh", "schedule": "@every -1m",
            }),
            ("auto_port_string_false", False, {
                "format": 1, "id": "par-bool", "name": "Parity Bool", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh", "web_ui": {"auto_port": "false"},
            }),
            ("healthcheck_zeros", True, {
                "format": 1, "id": "par-hc0", "name": "Parity HC0", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "healthcheck": {"interval_s": 0, "timeout_s": 0, "retries": 0},
            }),
            ("page_auto_port", False, {
                "format": 1, "id": "par-page-ap", "name": "Parity Page AP", "version": "1.0.0",
                "arch": "any", "kind": "page", "web_ui": {"static_dir": "web", "auto_port": True},
            }),
            ("page_unix_socket", False, {
                "format": 1, "id": "par-page-us", "name": "Parity Page US", "version": "1.0.0",
                "arch": "any", "kind": "page", "web_ui": {"static_dir": "web", "unix_socket": True},
            }),
            ("page_with_actions", False, {
                "format": 1, "id": "par-page-act", "name": "Parity Page Act", "version": "1.0.0",
                "arch": "any", "kind": "page", "web_ui": {"static_dir": "web"},
                "actions": [{"id": "act", "label": "Act", "command": "bin/act.sh"}],
            }),
            ("mcp_expose_status_string_true", False, {
                "format": 1, "id": "par-mcp-str", "name": "Parity MCP Str", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "mcp": {"expose_status": "true"},
            }),
            ("device_action_valid", True, {
                "format": 1, "id": "par-da-ok", "name": "Parity DA OK", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "web_ui": {"unix_socket": True, "device_action": {"label": "限速与连接", "path": "/#mac={mac}"}},
            }),
            ("device_action_no_listener", False, {
                "format": 1, "id": "par-da-nolisten", "name": "Parity DA NoListen", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "web_ui": {"device_action": {"label": "限速与连接"}},
            }),
            ("device_action_bad_path", False, {
                "format": 1, "id": "par-da-badpath", "name": "Parity DA BadPath", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "web_ui": {"unix_socket": True, "device_action": {"label": "限速与连接", "path": "//evil.test/#mac={mac}"}},
            }),
        ]
        for suffix, valid in (("x", True), ("xx", False)):
            cases.append(("device_action_utf8_" + suffix, valid, {
                "format": 1, "id": "par-da-utf8", "name": "Parity UTF8", "version": "1.0.0",
                "arch": "any", "kind": "service", "entry": "bin/run.sh",
                "web_ui": {"unix_socket": True, "device_action": {
                    "label": "设备", "path": "/" + "测" * 42 + suffix}},
            }))
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            env = {
                **os.environ,
                "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local",
                "GOWORK": "off", "CGO_ENABLED": "0",
            }
            rpkg_bin = work / "rpkg"
            built = subprocess.run(
                ["go", "build", "-buildvcs=false", "-trimpath", "-o", str(rpkg_bin), "./cmd/rpkg"],
                cwd=go_root, env=env, capture_output=True, timeout=180,
            )
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors="replace"))

            for name, expect_ok, manifest in cases:
                with self.subTest(case=name):
                    pdir = work / name
                    pdir.mkdir()
                    (pdir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                    if manifest.get("entry"):
                        ep = pdir / manifest["entry"]
                        ep.parent.mkdir(parents=True, exist_ok=True)
                        ep.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                        ep.chmod(0o755)
                    if manifest.get("kind") == "page":
                        (pdir / "web").mkdir(exist_ok=True)
                        (pdir / "web" / "index.html").write_text("<h1>ok</h1>", encoding="utf-8")

                    py_ok = True
                    try:
                        verifier._validate_manifest(manifest)
                    except ValueError:
                        py_ok = False
                    go_res = subprocess.run([str(rpkg_bin), "lint", "-dir", str(pdir)], capture_output=True, timeout=20)
                    go_ok = go_res.returncode == 0
                    self.assertEqual(py_ok, expect_ok, f"python result mismatch for {name}")
                    self.assertEqual(go_ok, expect_ok, f"go result mismatch for {name}: {go_res.stderr.decode(errors='replace')}")
                    self.assertEqual(py_ok, go_ok, f"go/python parity mismatch for {name}")


if __name__ == "__main__":
    unittest.main()
