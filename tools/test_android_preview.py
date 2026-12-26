"""Replay the Android dry-run gate and staging step in isolated temporary directories."""

import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PREVIEW = (WORKFLOWS / "release-dry-run.yml").read_text(encoding="utf-8")
CI = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
ANDROID = re.split(r"\n  [a-z-]+:\n", CI.split("\n  companion-android:\n", 1)[1], 1)[0]


def step(name):
    block = ANDROID.split("      - name: " + name, 1)[1].split("\n      - ", 1)[0]
    return textwrap.dedent(block.split("        run: |\n", 1)[1])


GATE = step("Identify Android sources")
BUILD = step("Build Android AAR")
VERIFY = step("Verify and isolate")
APK = "ZTEPlus-Tool-android-arm64-debug.apk"

# The generated ZIP has no executable code, credentials or signing material.
FAKE_BUILD = r"""
set -eu
test "$ANDROID_BUILD_TYPE" = debug
if [[ "$RETAIN_APK" == true ]]; then
    test "$2" = "0.0.0-preview-$EXPECTED_SHA"
else
    test "$2" = 0.0.0-ci
fi
printf '%s' "$SKIP_GOMOBILE_IF_AAR_EXISTS" > cache-mode
python3 -I - "$1" "$2" <<'PY'
import hashlib, json, os, sys, zipfile
from pathlib import Path
out = Path(sys.argv[1])
debug = Path("companion/android/app/build/outputs/apk/debug")
debug.mkdir(parents=True)
source = debug / "app-debug.apk"
mode = os.environ.get("CASE", "")
with zipfile.ZipFile(source, "w") as archive:
    archive.writestr("AndroidManifest.xml", b"fixture")
    archive.writestr("classes.dex", b"fixture")
    if mode != "missing-native":
        archive.writestr("lib/arm64-v8a/libgojni.so", b"fixture")
info = {"variantName":"release" if mode == "release" else "debug",
        "applicationId":"other" if mode == "foreign" else "io.zteplus.companion",
        "elements":[{"outputFile":source.name, "versionName":"old" if mode == "stale" else sys.argv[2]}]}
(debug / "output-metadata.json").write_text(json.dumps(info))
out.write_bytes(source.read_bytes())
checksum = out.with_suffix(".apk.sha256")
checksum.write_text(hashlib.sha256(out.read_bytes()).hexdigest() + "  " + out.name + "\n")
if mode == "missing":
    checksum.unlink()
if mode == "modified":
    source.write_bytes(b"different")
if mode == "bad-hash":
    checksum.write_text("0" * 64 + "  " + out.name + "\n")
if mode == "extra-record":
    checksum.write_text(checksum.read_text() + "0" * 64 + "  other.apk\n")
if mode in ("symlink", "hardlink"):
    out.unlink()
    if mode == "symlink":
        out.symlink_to(source.resolve())
    else:
        os.link(source, out)
for folder in (debug, out.parent):
    (folder / "other.apk").write_text("unrelated")
    (folder / "build.log").write_text("unrelated")
PY
"""


class AndroidPreviewContractTests(unittest.TestCase):
    def test_retention_is_manual_only_and_names_exact_files(self):
        for workflow in (CI, PREVIEW):
            self.assertRegex(workflow, r"\n      retain_debug_apk:\n        description: [^\n]+\n"
                                       r"        type: boolean\n        default: false\n")
            self.assertIn("permissions:\n  contents: read", workflow)
        self.assertIn("retain_debug_apk: ${{ inputs.retain_debug_apk }}", PREVIEW)
        self.assertIn("ref: ${{ needs.pin.outputs.sha }}", PREVIEW)
        for condition in ("github.event_name == 'workflow_dispatch'", "github.ref_type == 'branch'",
                          "github.workflow_ref == format('{0}/.github/workflows/release-dry-run.yml@{1}'",
                          "inputs.release_mode && !inputs.skip_packaging_checks", "inputs.retain_debug_apk == true"):
            self.assertIn(condition, ANDROID)
        self.assertIn("persist-credentials: false", ANDROID)
        self.assertNotRegex(ANDROID, r"secrets[.\[:]|ANDROID_KEYSTORE|assembleRelease|gh release|git push")
        self.assertEqual(ANDROID.count("EXPECTED_SHA: ${{ inputs.ref }}"), 3)
        self.assertIn("ANDROID_BUILD_TYPE: debug", ANDROID)
        self.assertIn("if: steps.android.outputs.build == 'true' && steps.android.outputs.retain != 'true'", ANDROID)
        self.assertEqual(ANDROID.count("uses: actions/upload-artifact@"), 1)
        upload = ANDROID.split("- name: Retain only", 1)[1]
        self.assertIn("if: steps.android.outputs.retain == 'true' && steps.verify_apk.outcome == 'success'", upload)
        self.assertIn("name: android-debug-preview-${{ inputs.ref }}-${{ github.run_attempt }}", upload)
        path = "${{ runner.temp }}/android-preview/ZTEPlus-Tool-android-arm64-debug-${{ inputs.ref }}.apk"
        self.assertEqual(textwrap.dedent(upload.split("path: |\n", 1)[1].split("          if-no-files-found:", 1)[0])
                         .splitlines(), [path, path + ".sha256"])
        self.assertIn("if-no-files-found: error", upload)
        self.assertIn("retention-days: 3", upload)

    @unittest.skipUnless(shutil.which("ruby"), "Ruby required for the CI YAML syntax check")
    def test_yaml_syntax(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["ruby", "-ryaml", "-e", "ARGV.each { |f| YAML.load_file(f) }",
                            WORKFLOWS / "release-dry-run.yml", WORKFLOWS / "ci.yml"],
                           check=True, timeout=10, cwd=tmp, env={"PATH": os.environ["PATH"], "HOME": tmp})


@unittest.skipUnless(all(shutil.which(cmd) for cmd in ("git", "bash", "python3")), "Git, Bash and Python required")
class AndroidPreviewReplayTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.output = self.root / "output"
        self.summary = self.root / "summary"
        self.env = {
            "PATH": os.environ["PATH"], "HOME": str(self.root), "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "test@example.invalid",
            "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "test@example.invalid",
            "GITHUB_OUTPUT": str(self.output), "GITHUB_STEP_SUMMARY": str(self.summary),
            "BRANCH_REHEARSAL": "true", "RETAIN_APK": "true", "ANDROID_BUILD_TYPE": "debug",
        }
        self.git("init", "--template=", "-q", ".")
        self.git("commit", "--allow-empty", "-q", "-m", "fixture")
        self.sha = self.git("rev-parse", "HEAD")
        self.env["EXPECTED_SHA"] = self.sha

    def git(self, *args):
        return subprocess.run(["git", *args], env=self.env, cwd=self.root, check=True, text=True,
                              capture_output=True, timeout=10).stdout.strip()

    def run_step(self, script, success=True, **values):
        self.assertNotIn("${{", script)
        self.output.write_text("")
        result = subprocess.run(["bash", "-c", script], cwd=self.root, text=True, capture_output=True,
                                timeout=10, env={**self.env, **values})
        self.assertEqual(result.returncode == 0, success, result.stderr + result.stdout)
        return self.output.read_text().splitlines()

    def sources(self):
        app = self.root / "companion/android/app"
        app.mkdir(parents=True)
        (app / "build.gradle.kts").write_text("// fixture")
        (self.root / "companion/core/mobile").mkdir(parents=True)
        script = self.root / "companion/scripts/build-android.sh"
        script.parent.mkdir(parents=True)
        script.write_text(FAKE_BUILD)
        return app

    def test_sha_and_historical_guard(self):
        self.assertEqual(self.run_step(GATE), [])
        self.assertIn("predates Android", self.summary.read_text())
        self.run_step(GATE, False, BRANCH_REHEARSAL="false", RETAIN_APK="false")
        self.run_step(GATE, False, EXPECTED_SHA="0" * 40)
        app = self.sources()
        self.run_step(GATE, False, EXPECTED_SHA=self.sha[:12])
        self.run_step(GATE, False, BRANCH_REHEARSAL="false")
        self.assertEqual(self.run_step(GATE, RETAIN_APK="false"), ["build=true"])
        self.assertEqual(self.run_step(GATE, BRANCH_REHEARSAL="false", RETAIN_APK="false"), ["build=true"])
        self.assertCountEqual(self.run_step(GATE), ["build=true", "retain=true"])
        (app / "build.gradle.kts").unlink()
        self.run_step(GATE, False)

    def test_regular_ci_keeps_cache_but_retained_build_rejects_stale_outputs(self):
        app = self.sources()
        temp = self.root / "temp"
        temp.mkdir()
        (app / "libs").mkdir()
        aar = app / "libs/zteplus.aar"
        aar.write_bytes(b"old")
        self.run_step(BUILD, False, RUNNER_TEMP=str(temp))
        self.assertFalse((self.root / "cache-mode").exists())
        temp = self.root / "normal"
        temp.mkdir()
        self.run_step(BUILD, RETAIN_APK="false", RUNNER_TEMP=str(temp))
        self.assertEqual((self.root / "cache-mode").read_text(), "1")
        self.assertFalse((temp / "android-preview").exists())
        aar.unlink()
        fresh = self.root / "fresh"
        fresh.mkdir()
        self.run_step(BUILD, False, RUNNER_TEMP=str(fresh))
        self.assertEqual((self.root / "cache-mode").read_text(), "1")

    def test_only_matching_new_debug_apk_and_checksum_are_staged(self):
        self.sources()
        temp = self.root / "temp"
        temp.mkdir()
        self.run_step(BUILD, RUNNER_TEMP=str(temp))
        self.assertEqual((self.root / "cache-mode").read_text(), "0")
        self.run_step(VERIFY, False, RUNNER_TEMP=str(temp), EXPECTED_SHA="0" * 40)
        self.run_step(VERIFY, RUNNER_TEMP=str(temp))
        stage = temp / "android-preview"
        name = f"ZTEPlus-Tool-android-arm64-debug-{self.sha}.apk"
        self.assertCountEqual([p.name for p in stage.iterdir()], [name, name + ".sha256"])
        data = (temp / "android-ci" / APK).read_bytes()
        self.assertEqual((stage / name).read_bytes(), data)
        self.assertEqual((stage / (name + ".sha256")).read_bytes(),
                         f"{hashlib.sha256(data).hexdigest()}  {name}\n".encode())
        self.run_step(VERIFY, False, RUNNER_TEMP=str(temp))

    def test_rejects_foreign_or_modified_outputs(self):
        app = self.sources()
        for case in ("missing", "modified", "bad-hash", "extra-record", "release",
                     "foreign", "stale", "symlink", "hardlink", "missing-native"):
            with self.subTest(case=case):
                temp = self.root / case
                temp.mkdir()
                self.run_step(BUILD, success=case != "missing", RUNNER_TEMP=str(temp), CASE=case)
                if case != "missing":
                    self.run_step(VERIFY, False, RUNNER_TEMP=str(temp))
                self.assertFalse((temp / "android-preview").exists())
                shutil.rmtree(app / "build")


if __name__ == "__main__":
    unittest.main()
