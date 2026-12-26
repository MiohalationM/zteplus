"""Offline guardrails for branch-scoped release rehearsals and Lite release contracts. No GitHub API calls."""

import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import unittest


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PREVIEW = (WORKFLOWS / "release-dry-run.yml").read_text(encoding="utf-8")
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
RELEASE = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")


def _make_elf64(ei_class=2, ei_data=1, e_type=2, e_machine=0xb7, p_types=(1,), trailer=b""):
    """Build a minimal synthetic ELF64 image for offline header/PT_INTERP gate tests."""
    e_phoff = 64
    e_phentsize = 56
    e_phnum = len(p_types)
    ident = bytearray(16)
    ident[0:4] = b"\x7fELF"
    ident[4] = ei_class
    ident[5] = ei_data
    ident[6] = 1
    hdr = bytes(ident) + struct.pack(
        "<HHIQQQIHHHHHH",
        e_type, e_machine, 1, 0, e_phoff, 0, 0, 64, e_phentsize, e_phnum, 0, 0, 0,
    )
    phdrs = b"".join(struct.pack("<IIQQQQQQ", pt, 0, 0, 0, 0, 0, 0, 0) for pt in p_types)
    return hdr + phdrs + trailer


def _extract_python_blocks(text):
    """Extract all dedented `python3 - <<'PY' ... PY` blocks from a workflow snippet."""
    blocks = []
    for match in re.finditer(r"python3 - <<'PY'\n(.*?)\n[ \t]+PY\b", text, flags=re.S):
        blocks.append(textwrap.dedent(match.group(1)))
    return blocks


class ReleaseDryRunTests(unittest.TestCase):
    def test_unsigned_ipa_rejects_ad_hoc_and_macho_signatures(self):
        script = (WORKFLOWS.parents[1] / "companion/scripts/build-ios.sh").read_text(encoding="utf-8")
        check = script[script.index("if SIGN_INFO="):script.index("# 6) Package")]
        stubs = """
            APP_BUNDLE=fixture
            EXECUTABLE=fixture
            codesign() { echo "$SIGNATURE" >&2; return "$SIGN_RC"; }
            otool() { echo "$COMMANDS"; }
        """
        unsigned = "fixture: code object is not signed at all"
        for info, rc, commands, valid in (
            (unsigned, 1, "LC_MAIN", True),
            ("Signature=adhoc", 0, "LC_MAIN", False),
            (unsigned, 1, "LC_CODE_SIGNATURE", False),
            ("unexpected tool failure", 1, "LC_MAIN", False),
        ):
            with self.subTest(info=info, commands=commands):
                env = dict(os.environ, SIGNATURE=info, SIGN_RC=str(rc), COMMANDS=commands)
                result = subprocess.run(["bash", "-ec", stubs + check], env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, valid, result.stderr)

    @unittest.skipUnless(shutil.which("ruby"), "Ruby required for workflow YAML syntax check")
    def test_workflow_yaml_syntax(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(
                [
                    "ruby", "-ryaml", "-e", "ARGV.each { |f| YAML.load_file(f) }",
                    str(WORKFLOWS / "ci.yml"),
                    str(WORKFLOWS / "release.yml"),
                    str(WORKFLOWS / "release-dry-run.yml"),
                ],
                check=True,
                timeout=10,
                cwd=tmp,
                env={"PATH": os.environ["PATH"], "HOME": tmp},
            )

    @unittest.skipUnless(shutil.which("bash"), "Bash required")
    def test_lite_reuse_tracks_shared_arm_dependencies(self):
        query = RELEASE[RELEASE.index("LITE_DEPS="):].split("if ! git rev-parse", 1)[0]
        self.assertIn("CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 go list", query)
        self.assertIn("-deps", query)
        self.assertIn('HEAD -- "${LITE_INPUTS[@]}"', RELEASE)
        imports = ["zteplus/internal/rpkgcheck", "zteplus/internal/rpkgexec/isolated", "zteplus/cmd/zteplus-lite"]
        script = "set -eu\ngo() { printf '%s\\n' \"$FAKE_DEPS\"; }\n" + query + 'printf "%s\\n" "${LITE_INPUTS[@]}"'
        for deps, valid in [(imports, True), ([], False), (imports[:-1], False), (imports + ["other/cmd"], False)]:
            result = subprocess.run(
                ["bash", "-c", script], cwd=WORKFLOWS.parents[1],
                env={"PATH": os.environ["PATH"], "FAKE_DEPS": "\n".join(deps)},
                text=True, capture_output=True, timeout=5,
            )
            self.assertEqual(result.returncode == 0, valid)
            if valid:
                self.assertEqual(
                    result.stdout.splitlines(),
                    ["src/zteplus/go.mod", "src/zteplus/go.sum"] + [f"src/{name}/" for name in imports],
                )

    @unittest.skipUnless(shutil.which("bash"), "Bash required")
    def test_lite_arm64_reuse_tracks_shared_arm64_dependencies(self):
        query = RELEASE[RELEASE.index("LITE_ARM64_DEPS="):].split("if ! git rev-parse", 1)[0]
        self.assertIn("CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go list", query)
        self.assertIn("-deps", query)
        self.assertIn('HEAD -- "${LITE_ARM64_INPUTS[@]}"', RELEASE)
        imports = ["zteplus/internal/rpkgcheck", "zteplus/internal/rpkgexec/isolated", "zteplus/cmd/zteplus-lite"]
        script = "set -eu\ngo() { printf '%s\\n' \"$FAKE_DEPS\"; }\n" + query + 'printf "%s\\n" "${LITE_ARM64_INPUTS[@]}"'
        for deps, valid in [(imports, True), ([], False), (imports[:-1], False), (imports + ["other/cmd"], False)]:
            result = subprocess.run(
                ["bash", "-c", script], cwd=WORKFLOWS.parents[1],
                env={"PATH": os.environ["PATH"], "FAKE_DEPS": "\n".join(deps)},
                text=True, capture_output=True, timeout=5,
            )
            self.assertEqual(result.returncode == 0, valid)
            if valid:
                self.assertEqual(
                    result.stdout.splitlines(),
                    ["src/zteplus/go.mod", "src/zteplus/go.sum"] + [f"src/{name}/" for name in imports],
                )

    def test_preview_has_no_publish_path_or_signing_credentials(self):
        self.assertIn("on:\n  workflow_dispatch:\n", PREVIEW)
        self.assertNotRegex(PREVIEW, r"(?m)^  (push|pull_request|workflow_call):")
        self.assertIn("CANDIDATE_SHA: ${{ inputs.commit_sha }}", PREVIEW)
        self.assertIn("ref: ${{ needs.pin.outputs.sha }}", PREVIEW)
        self.assertIn("uses: ./.github/workflows/ci.yml", PREVIEW)
        self.assertIn("release_mode: true", PREVIEW)
        self.assertIn("skip_packaging_checks: false", PREVIEW)
        for workflow in (PREVIEW, CI):
            self.assertIn("permissions:\n  contents: read", workflow)
            self.assertNotRegex(
                workflow,
                r"secrets[.\[:]|: write\b|write-all|publish_release|action-gh-release|"
                r"gh release|git push|\.github/workflows/release\.yml",
            )
            for step in workflow.split("uses: actions/checkout@")[1:]:
                self.assertIn("persist-credentials: false", step.split("\n      - ", 1)[0])

    def test_every_build_job_checks_out_the_pinned_sha(self):
        for job in ("web", "go", "go-test-heavy", "companion", "companion-desktop", "companion-android", "companion-ios", "tools"):
            with self.subTest(job=job):
                body = CI.split(f"\n  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z-]+:\n", body, 1)[0]
                self.assertIn("ref: ${{ inputs.ref }}", body)
        self.assertIn("ANDROID_BUILD_TYPE: debug", CI)
        self.assertIn("xz -t /tmp/zteplus.xz", CI)
        self.assertIn("xz -t /tmp/zteplus-lite-arm5.xz", CI)
        self.assertIn("xz -t /tmp/zteplus-lite-arm64.xz", CI)
        go_job = CI.split("\n  go:\n", 1)[1].split("\n  companion:\n", 1)[0]
        self.assertIn("net/http|encoding/json|regexp|os/exec|compress/gzip|html/template", go_job)
        self.assertIn("CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 go build", go_job)
        self.assertIn("CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build", go_job)
        self.assertIn("-o /tmp/zteplus-lite-arm5 ./cmd/zteplus-lite", go_job)
        self.assertIn("-o /tmp/zteplus-lite-arm64 ./cmd/zteplus-lite", go_job)
        self.assertIn("xz -9 --lzma2=dict=2MiB --check=crc32 -c /tmp/zteplus-lite-arm64 > /tmp/zteplus-lite-arm64.xz", go_job)

    def test_lite_arm64_reuse_fallback_and_signing_invariants(self):
        self.assertIn('LITE_REUSE_TAG: ""', RELEASE)
        self.assertIn('LITE_PINNED_SHA256: ""', RELEASE)
        self.assertIn('LITE_ARM64_PINNED_SHA256: ""', RELEASE)
        self.assertIn(
            'if [ "${REBUILD_LITE}" != "true" ] && [ -n "${LITE_REUSE_TAG:-}" ] && [ -n "${LITE_ARM64_PINNED_LOWER}" ]; then',
            RELEASE,
        )
        self.assertIn('-p "zteplus-lite-arm64.xz"', RELEASE)
        self.assertIn(
            "Could not download zteplus-lite-arm64.xz from ${LITE_REUSE_TAG}; falling back to from-source Go build.",
            RELEASE,
        )
        self.assertIn(
            "xz -9 --lzma2=dict=2MiB --check=crc32 -c dist/zteplus-lite-arm64 > dist/zteplus-lite-arm64.xz",
            RELEASE,
        )
        self.assertIn("sha256sum zteplus-lite-arm64.xz > zteplus-lite-arm64.xz.sha256", RELEASE)

        # Ensure /tmp/sign_elf.go signs zteplus, zteplus-lite-arm5, and zteplus-lite-arm64 before cleanup.
        sign_main = RELEASE.index("go run /tmp/sign_elf.go dist/zteplus\n")
        sign_arm5 = RELEASE.index("go run /tmp/sign_elf.go dist/zteplus-lite-arm5\n")
        sign_arm64 = RELEASE.index("go run /tmp/sign_elf.go dist/zteplus-lite-arm64\n")
        rm_signer = RELEASE.index("rm -f /tmp/sign_elf.go\n")
        self.assertLess(sign_main, sign_arm5)
        self.assertLess(sign_arm5, sign_arm64)
        self.assertLess(sign_arm64, rm_signer)

    def test_lite_arm64_elf64_and_size_gates_replay(self):
        ci_arm64_step = CI.split("Cross-compile and verify static ARM64 zteplus-lite-arm64.xz", 1)[1].split(
            "\n  companion:\n", 1
        )[0]
        ci_py = _extract_python_blocks(ci_arm64_step)
        self.assertEqual(len(ci_py), 3)  # VERSION, ELF64, XZ size/CRC32
        ci_elf_script, ci_xz_script = ci_py[1], ci_py[2]

        rel_arm64_section = RELEASE.split(
            "# Build or reuse static 64-bit ARM64 ZTEPlus-Lite (Beta)", 1
        )[1].split("rm -f /tmp/sign_elf.go", 1)[0]
        rel_py = _extract_python_blocks(rel_arm64_section)
        self.assertEqual(len(rel_py), 4)  # reuse XZ, reuse ELF64, build ELF64, build XZ
        rel_reuse_xz, rel_reuse_elf, rel_build_elf, rel_build_xz = rel_py

        elf_cases = [
            ("valid_static_aarch64", _make_elf64(p_types=(6, 4, 1, 1)), True),
            ("valid_with_ztepsig1", _make_elf64(p_types=(1,), trailer=b"ZTEPSIG1" + b"\xaa" * 64 + b"ZTEPSIG1"), True),
            ("reject_elf32_arm", _make_elf64(ei_class=1, e_machine=40), False),
            ("reject_x86_64", _make_elf64(e_machine=0x3e), False),
            ("reject_big_endian", _make_elf64(ei_data=2), False),
            ("reject_shared_object", _make_elf64(e_type=3), False),
            ("reject_dynamic_pt_interp", _make_elf64(p_types=(6, 3, 1)), False),
            ("reject_truncated", b"\x7fELF\x02\x01", False),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for label, script, target_path in (
                ("ci_elf64", ci_elf_script, "/tmp/zteplus-lite-arm64"),
                ("release_reuse_elf64", rel_reuse_elf, "/tmp/reuse-lite-arm64/zteplus-lite-arm64"),
                ("release_build_elf64", rel_build_elf, "dist/zteplus-lite-arm64"),
            ):
                fixture = root / f"{label}.bin"
                patched = script.replace(f'"{target_path}"', f'"{fixture}"')
                self.assertNotEqual(patched, script)
                for case_name, payload, should_pass in elf_cases:
                    with self.subTest(gate=label, case=case_name):
                        fixture.write_bytes(payload)
                        res = subprocess.run(
                            [sys.executable, "-I", "-c", patched],
                            cwd=root, text=True, capture_output=True, timeout=5,
                        )
                        self.assertEqual(res.returncode == 0, should_pass, res.stderr + res.stdout)

            xz_crc32_hdr = b"\xfd7zXZ\x00\x00\x01"
            xz_crc64_hdr = b"\xfd7zXZ\x00\x00\x04"
            for label, script, target_path, ceiling in (
                ("ci_xz", ci_xz_script, "/tmp/zteplus-lite-arm64.xz", 1730070),
                ("release_reuse_xz", rel_reuse_xz, "/tmp/reuse-lite-arm64/zteplus-lite-arm64.xz", 1730150),
                ("release_build_xz", rel_build_xz, "dist/zteplus-lite-arm64.xz", 1730150),
            ):
                fixture = root / f"{label}.xz"
                patched = script.replace(f'"{target_path}"', f'"{fixture}"')
                self.assertNotEqual(patched, script)
                xz_cases = [
                    ("at_ceiling_crc32", xz_crc32_hdr + b"\x00" * (ceiling - len(xz_crc32_hdr)), True),
                    ("over_ceiling_crc32", xz_crc32_hdr + b"\x00" * (ceiling + 1 - len(xz_crc32_hdr)), False),
                    ("crc64_rejected", xz_crc64_hdr + b"\x00" * 32, False),
                    ("empty_rejected", b"", False),
                ]
                for case_name, payload, should_pass in xz_cases:
                    with self.subTest(gate=label, case=case_name):
                        fixture.write_bytes(payload)
                        res = subprocess.run(
                            [sys.executable, "-I", "-c", patched],
                            cwd=root, text=True, capture_output=True, timeout=5,
                        )
                        self.assertEqual(res.returncode == 0, should_pass, res.stderr + res.stdout)

    def test_manifest_staging_and_release_notes_include_lite_arm64(self):
        manifest_step = RELEASE.split("name: Generate signed manifest.json", 1)[1].split(
            "name: Assemble full license compliance bundle", 1
        )[0]
        self.assertIn("LITE_ARM64_SHA256: ${{ steps.build.outputs.lite_arm64_sha256 }}", manifest_step)
        self.assertIn("IPA_NAME: ${{ needs.build-ios.outputs.ipa_name }}", manifest_step)
        self.assertIn("test -s dist/zteplus-lite-arm64.xz", manifest_step)
        self.assertIn("test -s dist/zteplus-lite-arm64.xz.sha256", manifest_step)
        self.assertIn('test -n "${LITE_ARM64_SHA256}"', manifest_step)

        script = _extract_python_blocks(manifest_step)[0].replace('"/tmp/manifest-', '"manifest-')
        for mode in ("env", "sha256_file_fallback"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "dist").mkdir()
                for suffix in ("windows-amd64.exe", "darwin-amd64.zip", "darwin-arm64.zip", "linux-amd64", "linux-arm64", "ios-arm64.ipa"):
                    (work / "dist" / f"ZTEPlus-Tool-{suffix}.sha256").write_text("a" * 64 + "\n", encoding="utf-8")
                arm64_sha = "d" * 64
                env = {
                    "REPO": "fixture/fixture",
                    "TAG": "v2.3.0",
                    "VERSION": "2.3.0",
                    "COMMIT": "ab12345",
                    "PUBLISHED": "2026-12-25T00:00:00Z",
                    "SIZE": "42",
                    "SHA256": "b" * 64,
                    "LITE_SHA256": "c" * 64,
                    "LITE_VERSION": "0.2.0-beta",
                    "APK_NAME": "ZTEPlus-Tool-android-debug-preview.apk",
                    "IPA_NAME": "ZTEPlus-Tool-ios-arm64.ipa",
                }
                if mode == "env":
                    env["LITE_ARM64_SHA256"] = arm64_sha.upper()
                else:
                    (work / "dist" / "zteplus-lite-arm64.xz.sha256").write_text(
                        f"{arm64_sha}  zteplus-lite-arm64.xz\n", encoding="utf-8"
                    )
                subprocess.run([sys.executable, "-I", "-c", script], env=env, cwd=work, check=True, timeout=10)
                manifest = json.loads((work / "manifest-base.json").read_text(encoding="utf-8"))
                canonical_v1 = (work / "manifest-canonical.txt").read_text(encoding="utf-8")
                canonical_v2 = (work / "manifest-canonical-v2.txt").read_text(encoding="utf-8")

                by_kind = {e["kind"]: e for e in manifest["files"]}
                self.assertEqual(len(manifest["files"]), len(by_kind))
                self.assertIn("zteplus-lite", by_kind)
                self.assertIn("zteplus-lite-arm64", by_kind)
                self.assertIn("tool-ios-arm64", by_kind)
                self.assertEqual(by_kind["tool-ios-arm64"]["name"], "ZTEPlus-Tool-ios-arm64.ipa")

                # Missing IPA artifact/env must fail closed.
                bad_env = dict(env)
                bad_env.pop("IPA_NAME")
                bad = subprocess.run([sys.executable, "-I", "-c", script], env=bad_env, cwd=work, capture_output=True, text=True, timeout=10)
                self.assertNotEqual(bad.returncode, 0)

                arm5 = by_kind["zteplus-lite"]
                self.assertEqual(arm5["name"], "zteplus-lite-arm5.xz")
                self.assertEqual(arm5["version"], "0.2.0-beta")
                self.assertEqual(arm5["sha256"], "c" * 64)

                arm64 = by_kind["zteplus-lite-arm64"]
                want_url = "https://github.com/fixture/fixture/releases/download/v2.3.0/zteplus-lite-arm64.xz"
                self.assertEqual(arm64["name"], "zteplus-lite-arm64.xz")
                self.assertEqual(arm64["kind"], "zteplus-lite-arm64")
                self.assertEqual(arm64["version"], "0.2.0-beta")
                self.assertEqual(arm64["url"], want_url)
                self.assertEqual(arm64["sha256"], arm64_sha)
                self.assertIn(f"file=zteplus-lite-arm64|zteplus-lite-arm64.xz|{arm64_sha}|{want_url}\n", canonical_v1)
                self.assertIn(
                    f"file=zteplus-lite-arm64|zteplus-lite-arm64.xz|0.2.0-beta|{arm64_sha}|{want_url}\n",
                    canonical_v2,
                )

        stage_step = RELEASE.split("name: Stage and verify release artifacts and checksums", 1)[1].split(
            "name: Evaluate release signing and publish gates", 1
        )[0]
        self.assertIn("IPA_NAME: ${{ needs.build-ios.outputs.ipa_name }}", stage_step)
        self.assertIn("sha256sum -c zteplus-lite-arm5.xz.sha256 && sha256sum -c zteplus-lite-arm64.xz.sha256", stage_step)
        self.assertIn("zteplus-lite-arm5.xz \\", stage_step)
        self.assertIn("zteplus-lite-arm64.xz \\", stage_step)
        self.assertIn('"${IPA_NAME}"; do', stage_step)
        self.assertIn("SHA256SUMS.txt", stage_step)

        notes_step = RELEASE.split("name: Prepare Release Notes", 1)[1].split(
            "name: Upload signed release bundle for publish job", 1
        )[0]
        notes_script = _extract_python_blocks(notes_step)[0]
        for arm5_reused, arm64_reused, reuse_tag, expect_fragment in (
            ("false", "false", "", "`ZTEPlus-Lite v0.2.0-beta`"),
            ("true", "false", "v2.2.0", "ARMv5 沿用 `v2.2.0`"),
            ("true", "true", "v2.3.0", "均沿用 `v2.3.0`"),
        ):
            with self.subTest(arm5_reused=arm5_reused, arm64_reused=arm64_reused), tempfile.TemporaryDirectory() as tmp:
                work = Path(tmp)
                (work / "dist").mkdir()
                env = {
                    "REPO": "fixture/fixture",
                    "TAG": "v2.4.0",
                    "TARGET_SHA": "1234567890abcdef" * 2 + "12345678",
                    "LITE_VERSION": "0.2.0-beta",
                    "LITE_REUSED": arm5_reused,
                    "LITE_ARM64_REUSED": arm64_reused,
                    "LITE_REUSE_TAG": reuse_tag,
                }
                subprocess.run([sys.executable, "-I", "-c", notes_script], env=env, cwd=work, check=True, timeout=10)
                rendered = (work / "dist" / "release-notes.md").read_text(encoding="utf-8")
                self.assertIn("zteplus-lite-arm5.xz", rendered)
                self.assertIn("zteplus-lite-arm64.xz", rendered)
                self.assertIn("ZTEPlus-Tool-ios-arm64.ipa", rendered)
                self.assertIn("未签名，需自行签名", rendered)
                self.assertIn(expect_fragment, rendered)

    @unittest.skipUnless(
        all(shutil.which(cmd) for cmd in ("git", "bash", "xz", "xzcat", "sha256sum")),
        "Git, Bash, xz, xzcat, and sha256sum required",
    )
    def test_lite_arm64_reuse_block_replay(self):
        # Execute the real ARM64 reuse shell block offline across reuse/fallback paths.
        reuse_block = textwrap.dedent(
            RELEASE.split("# Build or reuse static 64-bit ARM64 ZTEPlus-Lite (Beta) for ARM64 Lite routers.\n", 1)[1]
            .split('\n          if [ "${LITE_ARM64_REUSED}" != "true" ]; then', 1)[0]
        )
        self.assertNotIn("${{", reuse_block)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            reuse_tmp = root / "reuse-tmp"
            patched_block = reuse_block.replace("/tmp/reuse-lite-arm64", str(reuse_tmp))

            # Build a minimal git repository with Lite source inputs and a release tag.
            lite_dir = root / "src" / "zteplus" / "cmd" / "zteplus-lite"
            lite_dir.mkdir(parents=True)
            (root / "src" / "zteplus" / "go.mod").write_text("module zteplus\n", encoding="utf-8")
            (root / "src" / "zteplus" / "go.sum").write_text("", encoding="utf-8")
            (lite_dir / "main.go").write_text("package main\n", encoding="utf-8")
            (root / "dist").mkdir()

            base_env = {
                "PATH": os.environ["PATH"],
                "HOME": str(root),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "REPO": "fixture/fixture",
                "LITE_VERSION": "0.2.0-beta",
            }
            for cmd in (
                ["git", "init", "--template=", "-q", "."],
                ["git", "add", "."],
                ["git", "commit", "-q", "-m", "base"],
                ["git", "tag", "v2.2.0"],
            ):
                subprocess.run(cmd, cwd=root, env=base_env, check=True, capture_output=True, timeout=10)

            def make_xz(raw_elf):
                res = subprocess.run(
                    ["xz", "-9", "--lzma2=dict=2MiB", "--check=crc32", "-c"],
                    input=raw_elf, capture_output=True, check=True, timeout=10,
                )
                return res.stdout

            valid_xz = make_xz(_make_elf64(p_types=(6, 4, 1), trailer=b"ZTEPSIG1" + b"\x11" * 64 + b"ZTEPSIG1"))
            valid_sha = subprocess.run(
                ["sha256sum"], input=valid_xz, capture_output=True, check=True, timeout=5
            ).stdout.decode().split()[0]
            bad_elf_xz = make_xz(_make_elf64(p_types=(6, 3, 1)))  # dynamic PT_INTERP
            bad_elf_sha = subprocess.run(
                ["sha256sum"], input=bad_elf_xz, capture_output=True, check=True, timeout=5
            ).stdout.decode().split()[0]

            valid_fixture = root / "valid-arm64.xz"
            valid_fixture.write_bytes(valid_xz)
            bad_elf_fixture = root / "bad-elf-arm64.xz"
            bad_elf_fixture.write_bytes(bad_elf_xz)

            harness = textwrap.dedent("""\
                set -euo pipefail
                go() { printf '%s\\n' "zteplus/cmd/zteplus-lite"; }
                gh() {
                  if [ "${FAKE_GH_MODE:-missing}" = "missing" ]; then
                    return 1
                  fi
                  local outdir=""
                  while [ $# -gt 0 ]; do
                    if [ "$1" = "-D" ]; then
                      outdir="$2"
                      shift 2
                      continue
                    fi
                    shift
                  done
                  cp "${FAKE_GH_SRC}" "${outdir}/zteplus-lite-arm64.xz"
                }
            """) + patched_block + '\nprintf "REUSED=%s\\n" "${LITE_ARM64_REUSED}"\n'

            cases = [
                ("unpinned_older_tag", {"REBUILD_LITE": "false", "LITE_REUSE_TAG": "v2.2.0", "LITE_ARM64_PINNED_SHA256": ""}, False, "Skipping zteplus-lite-arm64.xz reuse"),
                ("missing_asset_on_tag", {"REBUILD_LITE": "false", "LITE_REUSE_TAG": "v2.2.0", "LITE_ARM64_PINNED_SHA256": valid_sha, "FAKE_GH_MODE": "missing"}, False, "Could not download zteplus-lite-arm64.xz"),
                ("pinned_valid_reuse", {"REBUILD_LITE": "false", "LITE_REUSE_TAG": "v2.2.0", "LITE_ARM64_PINNED_SHA256": valid_sha.upper(), "FAKE_GH_MODE": "ok", "FAKE_GH_SRC": str(valid_fixture)}, True, "Reused verified zteplus-lite-arm64.xz"),
                ("force_rebuild_flag", {"REBUILD_LITE": "true", "LITE_REUSE_TAG": "v2.2.0", "LITE_ARM64_PINNED_SHA256": valid_sha, "FAKE_GH_MODE": "ok", "FAKE_GH_SRC": str(valid_fixture)}, False, "Skipping zteplus-lite-arm64.xz reuse"),
                ("dynamic_elf_rejected", {"REBUILD_LITE": "false", "LITE_REUSE_TAG": "v2.2.0", "LITE_ARM64_PINNED_SHA256": bad_elf_sha, "FAKE_GH_MODE": "ok", "FAKE_GH_SRC": str(bad_elf_fixture)}, False, "failed ELF64 AArch64 static check"),
            ]
            for name, extra_env, expect_reused, expect_log in cases:
                with self.subTest(case=name):
                    dist_out = root / "dist" / "zteplus-lite-arm64.xz"
                    if dist_out.exists():
                        dist_out.unlink()
                    res = subprocess.run(
                        ["bash", "-c", harness], cwd=root, env={**base_env, **extra_env},
                        text=True, capture_output=True, timeout=15,
                    )
                    self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                    self.assertIn(f"REUSED={'true' if expect_reused else 'false'}", res.stdout)
                    self.assertIn(expect_log, res.stdout)
                    if expect_reused:
                        self.assertEqual(dist_out.read_bytes(), valid_xz)
                    else:
                        self.assertFalse(dist_out.exists())

            # Modifying Lite source invalidates reuse even with a matching pin.
            (lite_dir / "main.go").write_text("package main\n// changed\n", encoding="utf-8")
            for cmd in (["git", "add", "."], ["git", "commit", "-q", "-m", "change lite"]):
                subprocess.run(cmd, cwd=root, env=base_env, check=True, capture_output=True, timeout=10)
            dist_out = root / "dist" / "zteplus-lite-arm64.xz"
            if dist_out.exists():
                dist_out.unlink()
            res = subprocess.run(
                ["bash", "-c", harness], cwd=root,
                env={
                    **base_env,
                    "REBUILD_LITE": "false",
                    "LITE_REUSE_TAG": "v2.2.0",
                    "LITE_ARM64_PINNED_SHA256": valid_sha,
                    "FAKE_GH_MODE": "ok",
                    "FAKE_GH_SRC": str(valid_fixture),
                },
                text=True, capture_output=True, timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            self.assertIn("REUSED=false", res.stdout)
            self.assertIn("Lite ARM64 build inputs changed since v2.2.0", res.stdout)
            self.assertFalse(dist_out.exists())

    @unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "Git and Bash required")
    def test_actual_pin_step_accepts_only_commits_in_selected_branch_history(self):
        # Exercise the actual shell guard in a temporary, remote-free object store.
        # Never pass the developer's Git, Actions, or signing environment through.
        script = textwrap.dedent(PREVIEW.split("        run: |\n", 1)[1].split("\n\n  checks:", 1)[0])
        self.assertNotIn("${{", script)
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "output"
            env = {
                "HOME": tmp,
                "PATH": os.environ["PATH"],
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "test@example.invalid",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_COMMITTER_EMAIL": "test@example.invalid",
                "GITHUB_OUTPUT": str(output),
                "GITHUB_STEP_SUMMARY": str(Path(tmp) / "summary"),
            }

            def git(*args):
                return subprocess.run(
                    ["git", *args], env=env, cwd=tmp, input="", text=True,
                    capture_output=True, check=True, timeout=10,
                ).stdout.strip()

            git("init", "--bare", "--template=", "-q", ".")
            tree = git("mktree")
            base = git("commit-tree", tree, "-m", "base")
            head = git("commit-tree", tree, "-p", base, "-m", "selected")
            other = git("commit-tree", tree, "-p", base, "-m", "unrelated")
            for ref_type, candidate, allowed in (
                ("branch", head, True), ("branch", base.upper(), True),
                ("tag", head, False), ("branch", other, False),
                ("branch", tree, False), ("branch", "0" * 40, False),
                ("branch", head[:12], False), ("branch", "main", False),
                ("branch", "v2.0.0", False), ("branch", "", False),
                ("branch", head + "\nsha=" + other, False),
            ):
                with self.subTest(ref_type=ref_type, candidate=candidate):
                    output.write_text("", encoding="utf-8")
                    result = subprocess.run(
                        ["bash", "-c", script], cwd=tmp, text=True, timeout=10,
                        capture_output=True,
                        env=dict(env, GITHUB_SHA=head, GITHUB_REF_TYPE=ref_type, CANDIDATE_SHA=candidate),
                    )
                    self.assertEqual(result.returncode == 0, allowed, result.stderr)
                    expected = f"sha={candidate.lower()}\n" if allowed else ""
                    self.assertEqual(output.read_text(encoding="utf-8"), expected)

    @unittest.skipUnless(shutil.which("bash"), "Bash required")
    def test_publish_guard_deletes_stale_drafts_and_blocks_published_or_api_errors(self):
        self.assertLess(
            RELEASE.index("name: Verify staged checksums before publishing\n"),
            RELEASE.index("name: Verify tag still targets pinned commit and refuse overwriting published release\n"),
        )
        step = RELEASE.split(
            "name: Verify tag still targets pinned commit and refuse overwriting published release\n", 1
        )[1].split("      - name: Publish GitHub Release", 1)[0]
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        self.assertNotIn("${{", script)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deleted_log = root / "deleted.log"
            harness = textwrap.dedent("""\
                set -euo pipefail
                git() {
                  if [ "$1" = "fetch" ]; then
                    return 0
                  fi
                  if [ "$1" = "rev-parse" ]; then
                    printf '%s\\n' "${FAKE_LIVE_SHA}"
                    return 0
                  fi
                  return 1
                }
                gh() {
                  if [ "$1" = "release" ] && [ "$2" = "view" ]; then
                    case "${FAKE_VIEW_MODE}" in
                      not_found)
                        echo "release not found" >&2
                        return 1
                        ;;
                      api_error)
                        echo "HTTP 502 Bad Gateway" >&2
                        return 1
                        ;;
                      published)
                        echo '{"isDraft":false}'
                        return 0
                        ;;
                      draft)
                        echo '{"isDraft":true}'
                        return 0
                        ;;
                    esac
                  fi
                  if [ "$1" = "api" ] && [ "$2" = "--paginate" ]; then
                    if [ "${FAKE_API_LIST_FAIL:-0}" = "1" ]; then
                      echo "HTTP 500" >&2
                      return 1
                    fi
                    printf '%s' "${FAKE_RELEASES_TSV}"
                    return 0
                  fi
                  if [ "$1" = "api" ] && [ "$2" = "-X" ] && [ "$3" = "DELETE" ]; then
                    printf '%s\\n' "$4" >> "${DELETED_LOG}"
                    return 0
                  fi
                  return 1
                }
            """) + script

            base_env = {
                "PATH": os.environ["PATH"],
                "HOME": str(root),
                "TAG": "v2.3.2",
                "TARGET_SHA": "2f157550e0ebb855faa299d405a7321855d2c7a7",
                "FAKE_LIVE_SHA": "2f157550e0ebb855faa299d405a7321855d2c7a7",
                "REPO": "fixture/fixture",
                "DELETED_LOG": str(deleted_log),
            }

            cases = [
                ("clean_new_release", {"FAKE_VIEW_MODE": "not_found", "FAKE_RELEASES_TSV": "101\tfalse\tv2.3.1\n"}, True, []),
                ("reject_published_via_view", {"FAKE_VIEW_MODE": "published", "FAKE_RELEASES_TSV": "102\tfalse\tv2.3.2\n"}, False, []),
                ("reject_published_via_list", {"FAKE_VIEW_MODE": "draft", "FAKE_RELEASES_TSV": "102\tfalse\tv2.3.2\n103\ttrue\tv2.3.2\n"}, False, []),
                ("reject_view_api_error", {"FAKE_VIEW_MODE": "api_error", "FAKE_RELEASES_TSV": ""}, False, []),
                ("reject_list_api_error", {"FAKE_VIEW_MODE": "not_found", "FAKE_API_LIST_FAIL": "1", "FAKE_RELEASES_TSV": ""}, False, []),
                (
                    "delete_orphan_drafts_only",
                    {
                        "FAKE_VIEW_MODE": "draft",
                        "FAKE_RELEASES_TSV": "101\tfalse\tv2.3.1\n498119292\ttrue\tv2.3.2\n498149446\ttrue\tv2.3.2\n",
                    },
                    True,
                    ["repos/fixture/fixture/releases/498119292", "repos/fixture/fixture/releases/498149446"],
                ),
            ]
            for name, extra, should_pass, want_deleted in cases:
                with self.subTest(case=name):
                    if deleted_log.exists():
                        deleted_log.unlink()
                    res = subprocess.run(
                        ["bash", "-c", harness], cwd=root, env={**base_env, **extra},
                        text=True, capture_output=True, timeout=10,
                    )
                    self.assertEqual(res.returncode == 0, should_pass, res.stderr + res.stdout)
                    got_deleted = deleted_log.read_text(encoding="utf-8").splitlines() if deleted_log.exists() else []
                    self.assertEqual(got_deleted, want_deleted)


if __name__ == "__main__":
    unittest.main()
