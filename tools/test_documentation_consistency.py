"""Offline checks for documentation consistency."""

import json
import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class DocumentationConsistency(unittest.TestCase):
    def test_shared_package_size_exception(self):
        for name in ("README.md", "README_EN.md"):
            with self.subTest(name=name):
                lines = (ROOT / name).read_text(encoding="utf-8").splitlines()
                claims = [line for line in lines if "9–30 KiB" in line]
                self.assertTrue(claims)
                for line in claims:
                    self.assertRegex(line, r"(?i)tailscale slim.*3\.65 MiB")

    def test_latest_release_synced_across_site_and_docs(self):
        shared_ts = (ROOT / "site/src/shared.ts").read_text(encoding="utf-8")
        match = re.search(r"export const latestRelease = '(v\d+\.\d+\.\d+)'", shared_ts)
        self.assertIsNotNone(match, "site/src/shared.ts must declare latestRelease")
        latest = match.group(1)

        release_note = ROOT / "docs/versions" / f"{latest}.md"
        self.assertTrue(release_note.is_file(), f"missing release notes file: {release_note}")

        versions_readme = (ROOT / "docs/versions/README.md").read_text(encoding="utf-8")
        self.assertIn(f"**`{latest}`**", versions_readme)

        compat = (ROOT / "docs/COMPATIBILITY.md").read_text(encoding="utf-8")
        self.assertIn(f"**`{latest}`**", compat)

        site_docs = (ROOT / "site/src/docs.ts").read_text(encoding="utf-8")
        self.assertIn(f"docs/versions/{latest}.md", site_docs)

    def test_registered_profiles_linked_across_device_docs(self):
        contract = json.loads((ROOT / "docs/devices/profiles-contract.json").read_text(encoding="utf-8"))
        profiles = contract["profiles"]
        devices_readme = (ROOT / "docs/devices/README.md").read_text(encoding="utf-8")
        compat = (ROOT / "docs/COMPATIBILITY.md").read_text(encoding="utf-8")
        docs_index = (ROOT / "docs/README.md").read_text(encoding="utf-8")

        doc_files = re.findall(r"\]\((\w+)\.md\)", devices_readme)
        self.assertEqual(
            len(doc_files),
            len(profiles),
            "docs/devices/README.md row count must match profiles-contract.json",
        )
        for doc_board in doc_files:
            with self.subTest(board=doc_board):
                self.assertTrue(
                    (ROOT / "docs/devices" / f"{doc_board}.md").is_file(),
                    f"missing hardware archive docs/devices/{doc_board}.md",
                )
                self.assertIn(
                    f"devices/{doc_board}.md",
                    compat,
                    f"docs/COMPATIBILITY.md missing link to devices/{doc_board}.md",
                )
                self.assertIn(
                    f"{doc_board}.md",
                    docs_index,
                    f"docs/README.md directory tree missing {doc_board}.md",
                )
