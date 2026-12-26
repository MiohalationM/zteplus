"""Offline unit tests for tools/backup.py and tools/verify_backup.py."""
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import backup  # noqa: E402
import verify_backup  # noqa: E402
import zte_cfg  # noqa: E402


SAMPLE_XML = (
    b"<DB>\n"
    b"  <Tbl name=\"TelnetCfg\">\n"
    b"    <Row No=\"0\">\n"
    b"      <DM name=\"TS_Enable\" val=\"1\"/>\n"
    b"      <DM name=\"Lan_Enable\" val=\"1\"/>\n"
    b"    </Row>\n"
    b"  </Tbl>\n"
    b"</DB>\n"
)


def make_config_bin():
    key_str, iv_str = zte_cfg.KEY_CANDIDATES[0]
    return zte_cfg.encode(SAMPLE_XML, key_str, iv_str, 65536)


def write_manifest(directory):
    lines = []
    for name in sorted(os.listdir(directory)):
        path = os.path.join(directory, name)
        if os.path.isfile(path) and name != "manifest.sha256":
            lines.append("%s  %s" % (verify_backup.sha256_file(path), name))
    with open(os.path.join(directory, "manifest.sha256"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def make_tar_gz(path, files):
    with tarfile.open(path, "w:gz") as tf:
        for arcname, content in files.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))


class BackupVerifierTests(unittest.TestCase):
    def test_empty_manifest_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "manifest.sha256"), "w", encoding="utf-8") as fh:
                fh.write("\n")
            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertNotEqual(rc, 0)
            failed = {name for name, ok, _ in results if not ok}
            self.assertIn("manifest non-empty & well-formed", failed)
            self.assertIn("config.bin exists", failed)
            self.assertIn("device.json exists", failed)

    def test_corrupt_plugin_archive_with_matching_sha256_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "host": "192.168.5.1",
                    "verinfo": "softVersion=V1.0.0.4B8.8000",
                    "uname": "Linux SR7100 5.4.196 aarch64",
                    "plugin_paths": ["/Plugin/ssh32"],
                }, fh)
            with open(os.path.join(tmp, "plugin.tar.gz"), "wb") as fh:
                fh.write(b"NOT_A_VALID_GZIP_STREAM")
            write_manifest(tmp)

            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertNotEqual(rc, 0)
            failed = {name for name, ok, _ in results if not ok}
            self.assertIn("plugin archive readable", failed)

    def test_device_facts_missing_version_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                json.dump({"host": "192.168.5.1"}, fh)
            write_manifest(tmp)

            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertNotEqual(rc, 0)
            failed = {name for name, ok, _ in results if not ok}
            self.assertIn("device facts valid", failed)

    def test_config_only_mode_passes_for_stock_config_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            write_manifest(tmp)

            results, rc = verify_backup.verify_backup_dir(tmp, mode="config-only", output=[])
            self.assertEqual(rc, 0, results)

    def test_full_4b8_backup_passes_and_extracts_without_double_plugin(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "host": "192.168.5.1",
                    "verinfo": "softVersion=V1.0.0.4B8.8000",
                    "uname": "Linux SR7100 5.4.196 aarch64",
                    "plugin_paths": ["/Plugin/ssh32", "/Plugin/apps/ssh32"],
                }, fh)
            tar_path = os.path.join(tmp, "plugin.tar.gz")
            make_tar_gz(tar_path, {
                "Plugin/ssh32/start.sh": b"#!/bin/sh\n",
                "Plugin/apps/ssh32/start.sh": b"#!/bin/sh\n",
                "Plugin/apps/ssh32/control": b"Package: ssh32\n",
            })
            write_manifest(tmp)

            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertEqual(rc, 0, results)

            # Simulate `cd / && tar xzf -` into an isolated root directory
            extract_root = os.path.join(tmp, "rootfs")
            os.makedirs(extract_root)
            with tarfile.open(tar_path, "r:gz") as tf:
                # Older Python 3.10 patch releases lack extraction filters.
                options = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
                tf.extractall(extract_root, **options)
            self.assertTrue(os.path.isfile(os.path.join(extract_root, "Plugin", "apps", "ssh32", "start.sh")))
            self.assertFalse(os.path.exists(os.path.join(extract_root, "Plugin", "Plugin")))

    def test_nested_plugin_plugin_archive_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "host": "192.168.5.1",
                    "verinfo": "softVersion=V1.0.0.4B8.8000",
                    "uname": "Linux SR7100 5.4.196 aarch64",
                    "plugin_paths": ["/Plugin/ssh32"],
                }, fh)
            make_tar_gz(os.path.join(tmp, "plugin.tar.gz"), {
                "Plugin/Plugin/ssh32/start.sh": b"#!/bin/sh\n",
            })
            write_manifest(tmp)

            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertNotEqual(rc, 0)
            failed = {name for name, ok, _ in results if not ok}
            self.assertIn("plugin archive paths safe", failed)

    def test_backup_plugin_paths_cover_4b8_and_restore_uses_root(self):
        self.assertIn("/Plugin/apps/ssh32", backup.PLUGIN_PATHS)
        self.assertIn("/Plugin/apps/zteplus", backup.PLUGIN_PATHS)
        self.assertIn("/Plugin/zteplus", backup.PLUGIN_PATHS)
        restore_md = backup.render_restore_md("4b8-test", "root", "192.168.5.1", "backups/4b8-test")
        self.assertIn("cd / && tar xzf -", restore_md)
        self.assertNotIn("cd /Plugin && tar xzf -", restore_md)
        self.assertIn("grep -v 'TLSPW'", backup.DEVICE_CMDS["upgrade_switches"])


class ArchiveSafetyTests(unittest.TestCase):
    def test_validate_before_publishing_plugin_archive(self):
        with tempfile.TemporaryDirectory() as dest:
            path = os.path.join(dest, "plugin.tar.gz")
            with self.assertRaises(tarfile.ReadError):
                backup.save_plugin_archive(path, b"broken")
            self.assertEqual(os.listdir(dest), [])
            with tempfile.TemporaryDirectory() as work:
                source = os.path.join(work, "source.tar.gz")
                make_tar_gz(source, {"Plugin/zteplus/demo": b"demo"})
                with open(source, "rb") as stream:
                    data = stream.read()
                make_tar_gz(source, {"../escape": b"unsafe"})
                with open(source, "rb") as stream, self.assertRaises(ValueError):
                    backup.save_plugin_archive(path, stream.read())
            with self.assertRaises(EOFError):
                backup.save_plugin_archive(path, data[:-4])
            self.assertEqual(os.listdir(dest), [])
            backup.save_plugin_archive(path, data)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            with self.assertRaises(tarfile.ReadError):
                backup.save_plugin_archive(path, b"broken")
            with open(path, "rb") as saved:
                self.assertEqual(saved.read(), data)

    def test_validate_tar_archive_rejects_traversal_absolute_backslash(self):
        for name in ("../evil", "/etc/passwd", "Plugin\\..\\evil", "Plugin/../../x"):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "a.tar.gz")
                make_tar_gz(path, {name: b"x"})
                with self.assertRaises(ValueError):
                    backup.validate_tar_archive(path)

    def test_validate_tar_archive_rejects_device_and_escaping_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "a.tar.gz")
            with tarfile.open(path, "w:gz") as tf:
                link = tarfile.TarInfo("Plugin/ssh32/escape")
                link.type = tarfile.SYMTYPE
                link.linkname = "/etc/passwd"
                tf.addfile(link)
            with self.assertRaises(ValueError):
                backup.validate_tar_archive(path)

    def test_verify_rejects_unsafe_archive_and_manifest_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                fh.write(make_config_bin())
            with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                json.dump({
                    "host": "192.168.5.1",
                    "verinfo": "softVersion=V1.0.0.4B8.8000",
                    "uname": "Linux SR7100 5.4.196 aarch64",
                    "plugin_paths": ["/Plugin/ssh32"],
                }, fh)
            make_tar_gz(os.path.join(tmp, "plugin.tar.gz"), {
                "Plugin/ssh32/../escape": b"x",
            })
            write_manifest(tmp)
            with open(os.path.join(tmp, "manifest.sha256"), "a", encoding="utf-8") as fh:
                fh.write("%s  ../outside\n" % ("0" * 64))
            results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
            self.assertNotEqual(rc, 0)
            failed = {name for name, ok, _ in results if not ok}
            self.assertIn("plugin archive paths safe", failed)
            self.assertIn("manifest hashes", failed)

    def test_tar_cmd_and_validator_exclude_stock_web_credentials(self):
        cmd = backup.build_plugin_tar_cmd(["/Plugin/zteplus", "/Plugin/apps/zteplus"])
        self.assertIn("--exclude='stock-web.cred'", cmd)
        self.assertIn("--exclude='.stock-web.cred.tmp-*'", cmd)
        for bad_member in (
            "Plugin/zteplus/stock-web.cred",
            "Plugin/apps/zteplus/stock-web.cred",
            "Plugin/zteplus/.stock-web.cred.tmp-99123",
            "./Plugin/zteplus/stock-web.cred",
        ):
            with self.subTest(member=bad_member), tempfile.TemporaryDirectory() as tmp:
                tar_path = os.path.join(tmp, "plugin.tar.gz")
                make_tar_gz(tar_path, {
                    "Plugin/zteplus/config.json": b"{}",
                    bad_member: b'{"password":"secret"}',
                })
                with self.assertRaises(ValueError):
                    backup.validate_tar_archive(tar_path)
                with open(os.path.join(tmp, "config.bin"), "wb") as fh:
                    fh.write(make_config_bin())
                with open(os.path.join(tmp, "device.json"), "w", encoding="utf-8") as fh:
                    json.dump({
                        "host": "192.168.5.1",
                        "verinfo": "softVersion=V1.0.0.4B8.8000",
                        "uname": "Linux SR7100 5.4.196 aarch64",
                        "plugin_paths": ["/Plugin/zteplus"],
                    }, fh)
                write_manifest(tmp)
                results, rc = verify_backup.verify_backup_dir(tmp, mode="full", output=[])
                self.assertNotEqual(rc, 0)
                failed = {name for name, ok, _ in results if not ok}
                self.assertIn("plugin archive paths safe", failed)


if __name__ == "__main__":
    unittest.main()
