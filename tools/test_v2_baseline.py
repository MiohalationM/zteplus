"""Replay public model and firmware cases against a synthetic release, offline."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import fw_archive_audit
import health_check
import zte_cfg


# Use the UI model aliases where they differ from the hardware board name.
CASES = (
    ("be5100", "SR7100", ("4B8",), "full", "plugininfo"),
    ("sr7110", "SR7110", ("4B8",), "full", "plugininfo"),
    ("sr7310", "SR7310", ("4B8",), "full", "plugininfo"),
    ("sr7011", "SR7010", ("2B4",), "full", "qduu"),
    ("sr7410", "SR7410", ("7B4", "8B4"), "full", "plugininfo"),
    ("e2631", "E2631", ("7B6", "8B8"), "lite_beta", "owdpts"),
)


def build_fixture_manifest(tmp):
    """Run only the existing manifest generator, without credentials or signing."""
    release = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    step = release.split("name: Generate signed manifest.json", 1)[1]
    script = textwrap.dedent(step.split("python3 - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0])
    script = script.replace('"/tmp/manifest-', '"manifest-')
    (tmp / "dist").mkdir()
    for suffix in ("windows-amd64.exe", "darwin-amd64.zip", "darwin-arm64.zip",
                   "linux-amd64", "linux-arm64", "ios-arm64.ipa"):
        (tmp / "dist" / f"ZTEPlus-Tool-{suffix}.sha256").write_text("a" * 64, encoding="utf-8")
    env = {
        "REPO": "fixture/fixture", "TAG": "v2.0.0", "VERSION": "2.0.0",
        "COMMIT": "ab12345", "PUBLISHED": "2000-01-01T00:00:00Z", "SIZE": "42",
        "SHA256": "b" * 64, "LITE_SHA256": "c" * 64, "LITE_VERSION": "0.2.0-beta",
        "APK_NAME": "ZTEPlus-Tool-android-debug-preview.apk",
        "IPA_NAME": "ZTEPlus-Tool-ios-arm64.ipa",
    }
    subprocess.run([sys.executable, "-I", "-c", script], env=env, cwd=tmp, check=True, timeout=10)
    return json.loads((tmp / "manifest-base.json").read_text(encoding="utf-8"))


class ReleaseModelBaselineTests(unittest.TestCase):
    def test_six_models_keep_their_host_across_known_firmware_revisions(self):
        catalog = json.loads((ROOT / "docs/devices/profiles-contract.json").read_text(encoding="utf-8"))
        self.assertLessEqual({case[0] for case in CASES}, {p["id"] for p in catalog["profiles"]})
        with tempfile.TemporaryDirectory() as work:
            manifest = build_fixture_manifest(Path(work))
            canonical = (Path(work) / "manifest-canonical-v2.txt").read_text(encoding="utf-8")
        files = manifest["files"]
        self.assertEqual(len(files), len({f["kind"] for f in files}))
        self.assertFalse(any(f["name"].endswith(".rpkg") or "debug" in f["name"] for f in files))
        self.assertIn("lite_version=0.2.0-beta\n", canonical)
        hosts = {f["kind"]: f for f in files}
        for profile_id, board, revisions, tier, startup in CASES:
            with self.subTest(board=board):
                profile = zte_cfg.profile_by_board_or_model(board_type=board)
                self.assertEqual(profile["id"], profile_id)
                self.assertEqual(zte_cfg._support_tier(profile), tier)
                self.assertEqual(zte_cfg._autostart_mode(profile), startup)
                minimum = profile["firmware_min"]
                self.assertFalse(zte_cfg.firmware_supported(f"V1.0.0.{revisions[0]}.7999", minimum))
                for revision in revisions:
                    self.assertTrue(zte_cfg.firmware_supported(f"V1.0.0.{revision}.8000", minimum))
                if tier == "lite_beta":
                    entry = hosts["zteplus-lite"]
                    self.assertEqual(entry["name"], "zteplus-lite-arm5.xz")
                    self.assertEqual(entry["version"], manifest["lite_version"])
                    self.assertIn("file=zteplus-lite|zteplus-lite-arm5.xz|0.2.0-beta|", canonical)
                else:
                    entry = hosts["zteplus"]
                    self.assertEqual(entry["name"], "zteplus.xz")
                    self.assertEqual(entry["url"], manifest["url"])
                    self.assertEqual(entry["sha256"], manifest["sha256"])

    def test_sr7410_slot_and_plugin_number_change_independently(self):
        for root, plugin in ((8, 18), (9, 12)):
            with self.subTest(root=root):
                rows = fw_archive_audit.parse_mtd_table(
                    'mtd8: 04000000 00020000 "rootfs1"\n'
                    'mtd9: 04000000 00020000 "rootfs2"\n'
                    f'mtd{plugin}: 02a00000 00020000 "Plugin"'
                )
                active = fw_archive_audit.detect_active_firmware_mtd(f"root=/dev/mtdblock{root}", rows)
                self.assertEqual(active, f"mtd{root}")
                storage = next(row for row in rows if row["name"] == "Plugin")
                self.assertEqual(storage["dev"], f"mtd{plugin}")
                self.assertEqual(int(storage["size_hex"], 16), 42 << 20)

    def test_compact_memavailable_preserves_pressure_boundaries(self):
        # Assert measurement fidelity, not a blanket policy for admitting work.
        for kib in (61952, 67379, 74240, 98303, 98304):
            report = health_check.eval_runtime_resources({
                "runtime": f"MemAvailable: {kib} kB\nMemFree: 4096 kB\nSwapTotal: 0 kB",
                "softirqs": "CPU0 CPU1\nNET_RX: 99 1",
            })
            self.assertIn(f"MemAvailable={kib} kB", report["detail"])
            self.assertIn("NET_RX CPU0=99 CPU1=1", report["detail"])
        self.assertIn("MemAvailable unavailable", health_check.eval_runtime_resources({})["detail"])


if __name__ == "__main__":
    unittest.main()
