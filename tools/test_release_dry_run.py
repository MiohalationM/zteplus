"""Offline guardrails for branch-scoped release rehearsals. No GitHub API calls."""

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


class ReleaseDryRunTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "Bash required")
    def test_lite_reuse_tracks_shared_arm_dependencies(self):
        release = (WORKFLOWS / "release.yml").read_text(encoding="utf-8")
        query = release[release.index("LITE_DEPS="):].split("if ! git rev-parse", 1)[0]
        self.assertIn("CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=5 go list", query)
        self.assertIn('-deps', query)
        self.assertIn('HEAD -- "${LITE_INPUTS[@]}"', release)
        imports = ["zteplus/internal/rpkgcheck", "zteplus/internal/rpkgexec/isolated", "zteplus/cmd/zteplus-lite"]
        script = "set -eu\ngo() { printf '%s\\n' \"$FAKE_DEPS\"; }\n" + query + 'printf "%s\\n" "${LITE_INPUTS[@]}"'
        for deps, valid in [(imports, True), ([], False), (imports[:-1], False), (imports+["other/cmd"], False)]:
            result = subprocess.run(["bash", "-c", script], cwd=WORKFLOWS.parents[1],
                                    env={"PATH": os.environ["PATH"], "FAKE_DEPS": "\n".join(deps)},
                                    text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode == 0, valid)
            if valid:
                self.assertEqual(result.stdout.splitlines(), ["src/zteplus/go.mod", "src/zteplus/go.sum"] +
                                 [f"src/{name}/" for name in imports])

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
        for job in ("web", "go", "companion", "companion-desktop", "companion-android", "tools"):
            with self.subTest(job=job):
                body = CI.split(f"\n  {job}:\n", 1)[1]
                body = re.split(r"\n  [a-z-]+:\n", body, 1)[0]
                self.assertIn("ref: ${{ inputs.ref }}", body)
        self.assertIn("ANDROID_BUILD_TYPE: debug", CI)
        self.assertIn("xz -t /tmp/zteplus.xz", CI)
        self.assertIn("xz -t /tmp/zteplus-lite-arm5.xz", CI)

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


if __name__ == "__main__":
    unittest.main()
