"""Offline unit tests for tools/zte_cfg.py (multi-model BE5100 + SR7410 BE7200 Pro+)."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import zte_cfg  # noqa: E402


SYNTHETIC_STOCK_XML = (
    b"<DB>\n"
    b"  <Tbl name=\"PortControl\" RowCount=\"1\">\n"
    b"    <Row No=\"0\">\n"
    b"      <DM name=\"ServName\" val=\"TELNET\"/>\n"
    b"      <DM name=\"ServIPMode\" val=\"0\"/>\n"
    b"    </Row>\n"
    b"  </Tbl>\n"
    b"  <Tbl name=\"TelnetCfg\" RowCount=\"1\">\n"
    b"    <Row No=\"0\">\n"
    b"      <DM name=\"TS_Enable\" val=\"0\"/>\n"
    b"      <DM name=\"Lan_Enable\" val=\"0\"/>\n"
    b"      <DM name=\"Wan_Enable\" val=\"0\"/>\n"
    b"      <DM name=\"TS_Port\" val=\"23\"/>\n"
    b"      <DM name=\"TS_UName\" val=\"root\"/>\n"
    b"      <DM name=\"TS_UPwd\" val=\"\"/>\n"
    b"    </Row>\n"
    b"  </Tbl>\n"
    b"</DB>\n"
)


class DeviceProfileRegistryTests(unittest.TestCase):
    def test_be5100_is_first_and_sr7410_is_registered(self):
        profiles = zte_cfg.default_profiles()
        self.assertGreaterEqual(len(profiles), 2)
        self.assertEqual(profiles[0]["id"], "be5100")
        self.assertEqual(profiles[0]["board_type"], "SR7100")
        self.assertEqual(profiles[0]["firmware_min"], "V1.0.0.4B8.8000")

        sr7410 = zte_cfg.profile_by_id("sr7410")
        self.assertIsNotNone(sr7410)
        self.assertEqual(sr7410["id"], "sr7410")
        self.assertEqual(sr7410["board_type"], "SR7410")
        self.assertEqual(sr7410["firmware_min"], "V1.0.0.7B4.8000")
        self.assertEqual(sr7410["chunk_size"], 65536)
        self.assertEqual(
            sr7410["keys"],
            [("SR7410Key80748010", "SR7410Iv80748010")],
        )
        self.assertEqual(sr7410["telnet_table"], "TelnetCfg")
        self.assertEqual(sr7410["port_control_table"], "PortControl")
        self.assertEqual(sr7410["port_control_server"], "TELNET")

    def test_profile_by_board_or_model(self):
        p = zte_cfg.profile_by_board_or_model("", "SR7410")
        self.assertIsNotNone(p)
        self.assertEqual(p["id"], "sr7410")

        p2 = zte_cfg.profile_by_board_or_model("ZXSLC SR7410", "")
        self.assertIsNotNone(p2)
        self.assertEqual(p2["id"], "sr7410")

        p3 = zte_cfg.profile_by_board_or_model("BE7200 Pro+", "")
        self.assertIsNotNone(p3)
        self.assertEqual(p3["id"], "sr7410")

        p4 = zte_cfg.profile_by_board_or_model("ZXSLC SR7100", "")
        self.assertIsNotNone(p4)
        self.assertEqual(p4["id"], "be5100")

        self.assertIsNone(zte_cfg.profile_by_board_or_model("UnknownModel", "UNKNOWN"))

    def test_profile_by_key_separates_sr7410_from_be5100_and_unknown_families(self):
        p_sr7410 = zte_cfg.profile_by_key("SR7410Key80748010")
        self.assertIsNotNone(p_sr7410)
        self.assertEqual(p_sr7410["id"], "sr7410")

        p_be5100_primary = zte_cfg.profile_by_key("SR7110Key80718010")
        self.assertIsNotNone(p_be5100_primary)
        self.assertEqual(p_be5100_primary["id"], "be5100")

        p_be5100_board = zte_cfg.profile_by_key("SR7100Key80718010")
        self.assertIsNotNone(p_be5100_board)
        self.assertEqual(p_be5100_board["id"], "be5100")

        # Cross-family catch-all key must NOT masquerade as be5100.
        self.assertIsNone(zte_cfg.profile_by_key("SR7420Key80748010"))
        self.assertIsNone(zte_cfg.profile_by_key(""))

    def test_firmware_comparisons(self):
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.4B8.8000", "V1.0.0.4B8.8000"))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.3B7.8000", "V1.0.0.4B8.8000"))

        sr7410 = zte_cfg.profile_by_id("sr7410")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.7B4.8000", sr7410["firmware_min"]))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.8B1.8000", sr7410["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.6B9.8000", sr7410["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.4B8.8000", sr7410["firmware_min"]))


class SR7410ContainerRoundTripTests(unittest.TestCase):
    def test_sr7410_encode_discover_decode_roundtrip(self):
        sr7410 = zte_cfg.profile_by_id("sr7410")
        key_str, iv_str = sr7410["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, sr7410["chunk_size"])

        # Auto discovery detects SR7410 key/iv and maps to profile_id="sr7410".
        found_key, found_iv = zte_cfg.discover_key(blob)
        self.assertEqual((found_key, found_iv), ("SR7410Key80748010", "SR7410Iv80748010"))

        # Pinned profile discovery works identically.
        self.assertEqual(
            zte_cfg.discover_key(blob, profile_id="sr7410"),
            ("SR7410Key80748010", "SR7410Iv80748010"),
        )

        report, xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr7410")
        self.assertEqual(report["key"], "SR7410Key80748010")
        self.assertEqual(report["iv"], "SR7410Iv80748010")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(xml, SYNTHETIC_STOCK_XML)

    def test_sr7410_multi_chunk_roundtrip(self):
        sr7410 = zte_cfg.profile_by_id("sr7410")
        key_str, iv_str = sr7410["keys"][0]
        # Synthetic repetitive XML spanning 3 chunks (> 128 KiB).
        body = b"<Row No=\"0\"><DM name=\"Placeholder\" val=\"synthetic_entry\"/></Row>\n" * 2500
        large_xml = b"<DB><Tbl name=\"Synthetic\">\n" + body + b"</Tbl></DB>\n"
        self.assertGreater(len(large_xml), 131072)

        blob = zte_cfg.encode(large_xml, key_str, iv_str, sr7410["chunk_size"])
        report, xml = zte_cfg.roundtrip_report(blob, profile_id="sr7410")
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr7410")
        self.assertEqual(xml, large_xml)

    def test_be5100_container_rejected_when_pinned_to_sr7410(self):
        be5100 = zte_cfg.profile_by_id("be5100")
        key_str, iv_str = be5100["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, be5100["chunk_size"])

        report, _ = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "be5100")

        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="sr7410")

    def test_unknown_profile_and_corrupt_container_rejected(self):
        with self.assertRaises(ValueError):
            zte_cfg.keys_for_profile("nonexistent_model")
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(b"short")

        sr7410 = zte_cfg.profile_by_id("sr7410")
        key_str, iv_str = sr7410["keys"][0]
        blob = bytearray(zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, 65536))
        blob[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            zte_cfg.decode(bytes(blob), key_str, iv_str)

    def test_cli_list_profiles_and_profile_flag(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        text = buf.getvalue()
        self.assertIn("be5100\tSR7100\tV1.0.0.4B8.8000", text)
        self.assertIn("sr7410\tSR7410\tV1.0.0.7B4.8000", text)

        sr7410 = zte_cfg.profile_by_id("sr7410")
        key_str, iv_str = sr7410["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, 65536)
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = os.path.join(tmp, "config.bin")
            with open(cfg_path, "wb") as fh:
                fh.write(blob)
            out_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf):
                rc = zte_cfg.main(["--profile", "sr7410", cfg_path])
            self.assertEqual(rc, 0)
            self.assertIn("profile_id:    sr7410", out_buf.getvalue())
            self.assertIn("byte_identical: True", out_buf.getvalue())
            with open(cfg_path + ".xml", "rb") as fh:
                self.assertEqual(fh.read(), SYNTHETIC_STOCK_XML)


if __name__ == "__main__":
    unittest.main()
