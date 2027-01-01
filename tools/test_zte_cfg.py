"""Offline unit tests for tools/zte_cfg.py (multi-model BE5100 + SR7410 BE7200 Pro+)."""
import contextlib
import io
import os
import sys
import tempfile
import unittest
import zlib
from unittest import mock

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

        sr7310 = zte_cfg.profile_by_id("sr7310")
        self.assertIsNotNone(sr7310)
        self.assertEqual(sr7310["id"], "sr7310")
        self.assertEqual(sr7310["board_type"], "SR7310")
        self.assertEqual(sr7310["firmware_min"], "V1.0.0.4B8.8000")
        self.assertEqual(sr7310["chunk_size"], 65536)
        self.assertEqual(
            sr7310["keys"],
            [("SR7110Key80718010", "SR7110Iv80718010")],
        )
        self.assertEqual(sr7310["telnet_table"], "TelnetCfg")
        self.assertEqual(sr7310["port_control_table"], "PortControl")
        self.assertEqual(sr7310["port_control_server"], "TELNET")

        sr7110 = zte_cfg.profile_by_id("sr7110")
        self.assertIsNotNone(sr7110)
        self.assertEqual(sr7110["id"], "sr7110")
        self.assertEqual(sr7110["board_type"], "E3710P")
        self.assertIn("SR7110", sr7110["aliases"])
        self.assertEqual(sr7110["firmware_min"], "V1.0.0.4B8.8000")
        self.assertEqual(sr7110["chunk_size"], 65536)
        self.assertEqual(
            sr7110["keys"],
            [("SR7110Key80718010", "SR7110Iv80718010")],
        )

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

        p5 = zte_cfg.profile_by_board_or_model("", "SR7310")
        self.assertIsNotNone(p5)
        self.assertEqual(p5["id"], "sr7310")

        p6 = zte_cfg.profile_by_board_or_model("ZXSLC SR7310", "")
        self.assertIsNotNone(p6)
        self.assertEqual(p6["id"], "sr7310")

        p7 = zte_cfg.profile_by_board_or_model("BE6800 Pro+", "")
        self.assertIsNotNone(p7)
        self.assertEqual(p7["id"], "sr7310")

        # SR7110 (E3710P / BE5100 Pro+) must NOT be shadowed by be5100 ("BE5100").
        for model, board, want in [
            ("", "E3710P", "sr7110"),
            ("", "SR7110", "sr7110"),
            ("ZXSLC SR7110", "", "sr7110"),
            ("ZXSLC SR7110-000000", "", "sr7110"),
            ("BE5100 Pro+", "", "sr7110"),
            ("中兴巡天 BE5100 Pro+", "", "sr7110"),
            ("BE5100", "", "be5100"),
            ("ZXSLC SR7100", "", "be5100"),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], want, (model, board))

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

    def test_unknown_variants_do_not_fall_back_to_shorter_tokens(self):
        for model, board in (
            ("BE5100Pro+", ""), ("SR7100A", ""), ("BE5100", "SR7999"),
            ("BE5100 Pro+ / ZXSLC SR7999", ""), ("", "SR7100A"), ("XBE5100", ""),
            ("ZXHN E1630", ""), ("ZXHN E1630", "E1630"), ("ZXHN E1630", "type : E1630\n"),
            ("ZXHN E3630", ""), ("ZXHN E2639", ""),
            ("ZXSLC SR1000", ""), ("BE3600 Pro+", ""), ("BE3600Pro+", ""),
            ("星云 BE3600 Pro+", ""), ("中兴 AX3000 Pro", ""),
            ("中兴晴天 BE5100", ""),
        ):
            with self.subTest(model=model, board=board):
                self.assertIsNone(zte_cfg.profile_by_board_or_model(model, board))

    def test_sr7420_uses_devinfo_to_distinguish_max_from_pro_plus(self):
        for model in ("ZXSLC SR7420", "BE7200 Max", "中兴问天 BE7200MAX"):
            with self.subTest(model=model):
                self.assertEqual(zte_cfg.profile_by_board_or_model(model)["id"], "sr7420")
        self.assertIsNone(zte_cfg.profile_by_board_or_model("BE7200 Max / ZXSLC SR7420A"))
        self.assertIsNone(zte_cfg.profile_by_board_or_model("BE7200Max / ZXSLC SR7420A"))
        self.assertEqual(zte_cfg.profile_by_board_or_model("BE7200Max / ZXSLC SR7410")["id"], "sr7410")
        profile = zte_cfg.profile_by_id("sr7420")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.2B4.8000", profile["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.2B3.8000", profile["firmware_min"]))
        self.assertFalse(zte_cfg.profile_accepts_key(profile, "SR7420Key80748010"))
        pro = zte_cfg.profile_by_id("sr7410")
        xml = SYNTHETIC_STOCK_XML.replace(
            b"</DB>",
            b'<Tbl name="DevInfo"><Row No="0"><DM name="HostName" val="SR7420-test"/></Row></Tbl></DB>',
        )
        blob = zte_cfg.encode(xml, *pro["keys"][0], 65536)
        for pin in ("auto", "sr7420"):
            report, decoded = zte_cfg.roundtrip_report(blob, profile_id=pin)
            self.assertEqual(report["profile_id"], "sr7420")
            self.assertTrue(report["byte_identical"])
            self.assertEqual(decoded, xml)
        with self.assertRaisesRegex(ValueError, "profile conflict"):
            zte_cfg.roundtrip_report(blob, profile_id="sr7410")

    def test_firmware_supported_requires_two_valid_versions(self):
        for bad in ("Vunknown", "V9.9.9.invalid", "V1.0.0.4B8.1073741825", "V９.0.0.4B8.8000"):
            with self.subTest(bad=bad):
                self.assertFalse(zte_cfg.firmware_supported(bad))
                self.assertFalse(zte_cfg.firmware_supported(zte_cfg.FIRMWARE_MIN, bad))

    def test_firmware_comparisons(self):
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.4B8.8000", "V1.0.0.4B8.8000"))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.3B7.8000", "V1.0.0.4B8.8000"))

        sr7410 = zte_cfg.profile_by_id("sr7410")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.7B4.8000", sr7410["firmware_min"]))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.8B1.8000", sr7410["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.6B9.8000", sr7410["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.4B8.8000", sr7410["firmware_min"]))


class SR7410ContainerRoundTripTests(unittest.TestCase):
    def test_roundtrip_validates_original_deflate_frames_across_compressors(self):
        # Model a stock encoder that does not emit the host zlib's bitstream.
        key, iv = zte_cfg.profile_by_id("sr7420")["keys"][0]
        compress = zlib.compress
        with mock.patch.object(zlib, "compress", lambda data, level: compress(data, 1)):
            blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key, iv, 256)
        self.assertNotEqual(blob, zte_cfg.encode(SYNTHETIC_STOCK_XML, key, iv, 256))
        report, xml = zte_cfg.roundtrip_report(blob, profile_id="sr7420")
        self.assertEqual(xml, SYNTHETIC_STOCK_XML)
        self.assertTrue(report["byte_identical"])

        # The outer header must still be rebuilt, never copied verbatim.
        noncanonical = blob[:12] + b"\x01" + blob[13:]
        report, _ = zte_cfg.roundtrip_report(noncanonical, profile_id="sr7420")
        self.assertFalse(report["byte_identical"])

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
        self.assertIn("sr7310\tSR7310\tV1.0.0.4B8.8000", text)
        self.assertIn("sr7110\tE3710P\tV1.0.0.4B8.8000", text)
        self.assertIn("sr7011\tSR7011\tV1.0.0.2B4.8000", text)
        self.assertIn("e2631\tE1630\tV1.0.0.7B6.8000", text)
        self.assertIn("e2631\tE1630\tV1.0.0.7B6.8000\tAX3000 / ZXHN E2631\tlite_beta", text)
        self.assertIn("be5100\tSR7100\tV1.0.0.4B8.8000\tBE5100 / ZXSLC SR7100\tfull", text)

        sr7310 = zte_cfg.profile_by_id("sr7310")
        k73, iv73 = sr7310["keys"][0]
        blob73 = zte_cfg.encode(SYNTHETIC_STOCK_XML, k73, iv73, 65536)
        rep73, xml73 = zte_cfg.roundtrip_report(blob73, profile_id="sr7310")
        self.assertTrue(rep73["byte_identical"])
        self.assertEqual(rep73["profile_id"], "sr7310")
        self.assertEqual(xml73, SYNTHETIC_STOCK_XML)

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

    def test_pinned_profile_rejects_shared_key_devinfo_conflict_before_export(self):
        profile = zte_cfg.profile_by_id("sr7310")
        xml = (b'<DB><Tbl name="DevInfo"><Row No="0">'
               b'<DM name="ModelName" val="ZXSLC SR7310"/></Row></Tbl></DB>')
        blob = zte_cfg.encode(xml, *profile["keys"][0], profile["chunk_size"])
        with self.assertRaisesRegex(ValueError, "be5100.*DevInfo.*sr7310"):
            zte_cfg.roundtrip_report(blob, profile_id="be5100")
        report, _ = zte_cfg.roundtrip_report(blob, profile_id="sr7310")
        self.assertTrue(report["byte_identical"])
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "fixture.bin")
            with open(path, "wb") as fh:
                fh.write(blob)
            with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as exc:
                zte_cfg.main(["--profile", "be5100", path])
            self.assertEqual(exc.exception.code, 2)
            self.assertIn("profile conflict", err.getvalue())
            self.assertFalse(os.path.exists(path + ".xml"))

    def test_auto_roundtrip_distinguishes_shared_key_siblings_via_devinfo(self):
        sr7310 = zte_cfg.profile_by_id("sr7310")
        key_str, iv_str = sr7310["keys"][0]

        # 1. ModelName with reversed attribute order identifies sr7310 over be5100.
        xml_model = (
            b'<DB><Tbl RowCount="1" name="DevInfo"><Row No="0">'
            b'<DM val="ZXSLC SR7310" name="ModelName"/>'
            b'<DM name="HostName" val="MyCustomRouter"/>'
            b"</Row></Tbl></DB>\n"
        )
        blob_model = zte_cfg.encode(xml_model, key_str, iv_str, 65536)
        rep, _ = zte_cfg.roundtrip_report(blob_model)
        self.assertTrue(rep["byte_identical"])
        self.assertEqual(rep["profile_id"], "sr7310")

        # 2. ProductClass identifies sr7310 when ModelName is absent.
        xml_pc = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM val="BE6800 Pro+" name="ProductClass"/>'
            b"</Row></Tbl></DB>\n"
        )
        rep_pc, _ = zte_cfg.roundtrip_report(zte_cfg.encode(xml_pc, key_str, iv_str, 65536))
        self.assertEqual(rep_pc["profile_id"], "sr7310")

        # 3. HostName identifies sr7310 when ModelName/ProductClass are absent.
        xml_host = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="HostName" val="ZXSLC SR7310-000000"/>'
            b"</Row></Tbl></DB>\n"
        )
        rep_host, _ = zte_cfg.roundtrip_report(zte_cfg.encode(xml_host, key_str, iv_str, 65536))
        self.assertEqual(rep_host["profile_id"], "sr7310")

        # 4. Spoofed cross-family DevInfo (SR7410 inside SR7110-key container) fails AcceptsKey
        #    and safely falls back to profile_by_key (be5100).
        xml_spoof = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="ModelName" val="ZXSLC SR7410"/>'
            b"</Row></Tbl></DB>\n"
        )
        rep_spoof, _ = zte_cfg.roundtrip_report(zte_cfg.encode(xml_spoof, key_str, iv_str, 65536))
        self.assertEqual(rep_spoof["profile_id"], "be5100")

        # 5. Without DevInfo, shared key falls back to profile_by_key (be5100).
        rep_fallback, _ = zte_cfg.roundtrip_report(zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, 65536))
        self.assertEqual(rep_fallback["profile_id"], "be5100")

        # 6. SR7110 HostName and BE5100 Pro+ ModelName resolve to sr7110 (not shadowed by be5100).
        xml_7110 = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="HostName" val="ZXSLC SR7110-000000"/>'
            b"</Row></Tbl></DB>\n"
        )
        rep_7110, _ = zte_cfg.roundtrip_report(zte_cfg.encode(xml_7110, key_str, iv_str, 65536))
        self.assertEqual(rep_7110["profile_id"], "sr7110")

        xml_7110_pro = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="ModelName" val="BE5100 Pro+"/>'
            b"</Row></Tbl></DB>\n"
        )
        rep_7110_pro, _ = zte_cfg.roundtrip_report(zte_cfg.encode(xml_7110_pro, key_str, iv_str, 65536))
        self.assertEqual(rep_7110_pro["profile_id"], "sr7110")

    def test_shared_4b8_sr7110_devinfo_allows_pinned_sr7310_and_preserves_conflicts(self):
        sr7310 = zte_cfg.profile_by_id("sr7310")
        be5100 = zte_cfg.profile_by_id("be5100")
        sr7110 = zte_cfg.profile_by_id("sr7110")
        key_str, iv_str = sr7310["keys"][0]

        for val, want in [
            ("SR7110", True),
            ("ZXSLC SR7110", True),
            ("ZXSLC SR7110-000000", True),
            ("E3710P", False),
            ("BE5100 Pro+", False),
            ("BE5100 Pro+ / ZXSLC SR7110", False),
            ("BE5100Pro+ / ZXSLC SR7110", False),
            ("ZXSLC SR7110A", False),
            ("ZXSLC SR7110 / SR7999", False),
            ("ZXSLC SR7100", False),
        ]:
            self.assertEqual(zte_cfg.profile_accepts_shared_devinfo(sr7310, val), want, val)
        self.assertTrue(zte_cfg.profile_accepts_shared_devinfo(be5100, "ZXSLC SR7110"))
        self.assertFalse(zte_cfg.profile_accepts_shared_devinfo(be5100, "BE5100Pro+ / ZXSLC SR7110"))
        self.assertFalse(zte_cfg.profile_accepts_shared_devinfo(sr7110, "ZXSLC SR7110"))

        # Pinned sr7310 and be5100 accept shared-base SR7110 DevInfo in any field.
        for field_xml in (
            b'<DM name="ModelName" val="ZXSLC SR7110"/>',
            b'<DM name="ProductClass" val="ZXSLC SR7110"/>',
            b'<DM name="HostName" val="ZXSLC SR7110-000000"/>',
        ):
            xml = b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">' + field_xml + b"</Row></Tbl></DB>\n"
            blob = zte_cfg.encode(xml, key_str, iv_str, 65536)
            for pid in ("sr7310", "be5100", "sr7110"):
                rep, _ = zte_cfg.roundtrip_report(blob, profile_id=pid)
                self.assertTrue(rep["byte_identical"])
                self.assertEqual(rep["profile_id"], pid)
            rep_auto, _ = zte_cfg.roundtrip_report(blob, profile_id="auto")
            self.assertEqual(rep_auto["profile_id"], "sr7110")

        # Specific SR7310 HostName overrides shared-base SR7110 ModelName even in auto mode.
        xml_mixed = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="ModelName" val="ZXSLC SR7110"/>'
            b'<DM name="HostName" val="ZXSLC SR7310-000000"/>'
            b"</Row></Tbl></DB>\n"
        )
        blob_mixed = zte_cfg.encode(xml_mixed, key_str, iv_str, 65536)
        rep_mixed, _ = zte_cfg.roundtrip_report(blob_mixed, profile_id="auto")
        self.assertEqual(rep_mixed["profile_id"], "sr7310")
        with self.assertRaisesRegex(ValueError, "profile conflict"):
            zte_cfg.roundtrip_report(blob_mixed, profile_id="sr7110")

        # Unique SR7110 markers or BE5100 markers still fail closed for pinned sr7310.
        for bad_val in ("E3710P", "BE5100 Pro+", "BE5100 Pro+ / ZXSLC SR7110", "ZXSLC SR7100"):
            xml_bad = (
                b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
                b'<DM name="ModelName" val="' + bad_val.encode("utf-8") + b'"/>'
                b"</Row></Tbl></DB>\n"
            )
            blob_bad = zte_cfg.encode(xml_bad, key_str, iv_str, 65536)
            with self.assertRaisesRegex(ValueError, "profile conflict"):
                zte_cfg.roundtrip_report(blob_bad, profile_id="sr7310")

    def test_plain_size_multiple_of_16_adds_full_zero_block(self):
        import struct
        from aes_pure import cbc_decrypt

        key_str, iv_str = "SR7110Key80718010", "SR7110Iv80718010"
        found = None
        # Grow a non-repeating field so both zlib and zlib-ng cover a whole
        # block of compressed lengths. Repeated "ab" can stay the same size.
        alphabet = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        for i in range(len(alphabet) + 1):
            xml = (
                b'<DB><Tbl name="PadTest"><Row No="0"><DM name="V" val="'
                + alphabet[:i]
                + b'"/></Row></Tbl></DB>'
            )
            blob = zte_cfg.encode(xml, key_str, iv_str, 65536)
            ps, cs, _ = struct.unpack(">3I", blob[60:72])
            if ps % 16 == 0:
                found = (xml, blob, ps, cs)
                break
        self.assertIsNotNone(found, "failed to construct synthetic plain_size % 16 == 0 XML")
        xml, blob, ps, cs = found
        self.assertEqual(cs, ps + 16)
        full_plain = cbc_decrypt(
            zte_cfg.sha256(key_str.encode()),
            zte_cfg.sha256(iv_str.encode())[:16],
            blob[72:],
        )
        self.assertEqual(full_plain[ps:], bytes(16))
        rep, dec_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(rep["byte_identical"])
        self.assertEqual(dec_xml, xml)

    def test_e2631_profile_auto_discover_and_roundtrip(self):
        e2631 = zte_cfg.profile_by_id("e2631")
        self.assertIsNotNone(e2631)
        self.assertEqual(e2631["board_type"], "E1630")
        self.assertEqual(e2631["firmware_min"], "V1.0.0.7B6.8000")
        self.assertTrue(e2631.get("no_plugin_platform"))
        self.assertTrue(e2631.get("lite_platform"))
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXHN E2631", "")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_board_or_model("", "E1630")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_key("E2631Key13515211")["id"], "e2631")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.7B6.8000", e2631["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.7B5.8000", e2631["firmware_min"]))

        key_str, iv_str = e2631["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, e2631["chunk_size"])
        self.assertEqual(zte_cfg.discover_key(blob), (key_str, iv_str))
        rep, dec_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(rep["byte_identical"])
        self.assertEqual(rep["profile_id"], "e2631")
        self.assertEqual(rep["support_tier"], "lite_beta")
        self.assertTrue(rep["no_plugin_platform"])
        self.assertTrue(rep["lite_platform"])
        self.assertEqual(dec_xml, SYNTHETIC_STOCK_XML)

        sr7410 = zte_cfg.profile_by_id("sr7410")
        k74, iv74 = sr7410["keys"][0]
        blob74 = zte_cfg.encode(SYNTHETIC_STOCK_XML, k74, iv74, sr7410["chunk_size"])
        rep74, _ = zte_cfg.roundtrip_report(blob74)
        self.assertEqual(rep74["support_tier"], "full")
        self.assertFalse(rep74["no_plugin_platform"])
        self.assertFalse(rep74["lite_platform"])

        unknown_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, "UNKNKey000000000", "UNKNKey000000000", 65536)
        with self.assertRaisesRegex(ValueError, "DEVICE_PROFILES"):
            zte_cfg.discover_key(unknown_blob)


class SR7011ContainerRoundTripTests(unittest.TestCase):
    def test_sr7011_profile_lookup_and_key_isolation(self):
        sr7011 = zte_cfg.profile_by_id("sr7011")
        self.assertIsNotNone(sr7011)
        self.assertEqual(sr7011["board_type"], "SR7011")
        self.assertEqual(sr7011["aliases"], ["SR7010", "BE3600Pro", "BE3600"])
        self.assertEqual(sr7011["firmware_min"], "V1.0.0.2B4.8000")
        self.assertEqual(sr7011["chunk_size"], 65536)
        self.assertEqual(
            sr7011["keys"],
            [("SR7010Key80718010", "SR7010Iv80718010")],
        )
        self.assertTrue(sr7011.get("qd_boot_platform"))
        self.assertEqual(sr7011.get("autostart_mode"), "qduu")
        self.assertFalse(sr7011.get("no_plugin_platform"))
        self.assertFalse(sr7011.get("lite_platform"))

        be5100 = zte_cfg.profile_by_id("be5100")
        self.assertNotIn(
            ("SR7010Key80718010", "SR7010Iv80718010"),
            be5100["keys"],
        )
        self.assertIn(
            ("SR7010Key80718010", "SR7010Iv80718010"),
            zte_cfg.KEY_CANDIDATES,
        )

        for model, board in [
            ("", "SR7011"),
            ("", "SR7010"),
            ("", "BE3600Pro"),
            ("", "BE3600"),
            ("ZXSLC SR7011", ""),
            ("ZXSLC SR7010", ""),
            ("BE3600Pro", ""),
            ("BE3600 Pro", ""),
            ("中兴巡天 BE3600 Pro", ""),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "sr7011", (model, board))

        self.assertEqual(zte_cfg.profile_by_key("SR7010Key80718010")["id"], "sr7011")
        self.assertTrue(zte_cfg.profile_accepts_key(sr7011, "SR7010Key80718010"))
        self.assertFalse(zte_cfg.profile_accepts_key(zte_cfg.profile_by_id("be5100"), "SR7010Key80718010"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr7011, "SR7110Key80718010"))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.2B4.8000", sr7011["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.1B9.8000", sr7011["firmware_min"]))

    def test_sr7011_encode_decode_enable_lan_telnet_byte_identical(self):
        sr7011 = zte_cfg.profile_by_id("sr7011")
        key_str, iv_str = sr7011["keys"][0]
        self.assertIn((key_str, iv_str), zte_cfg.KEY_CANDIDATES)

        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, sr7011["chunk_size"])
        found_key, found_iv = zte_cfg.discover_key(blob)
        self.assertEqual((found_key, found_iv), ("SR7010Key80718010", "SR7010Iv80718010"))

        xml_bytes, chunk, _plain = zte_cfg.decode(blob, found_key, found_iv)
        self.assertEqual(xml_bytes, SYNTHETIC_STOCK_XML)
        self.assertEqual(chunk, 65536)

        patched_str = (
            xml_bytes.decode("utf-8")
            .replace('name="ServIPMode" val="0"', 'name="ServIPMode" val="1"')
            .replace('name="TS_Enable" val="0"', 'name="TS_Enable" val="1"')
            .replace('name="Lan_Enable" val="0"', 'name="Lan_Enable" val="1"')
            .replace('name="TS_UPwd" val=""', 'name="TS_UPwd" val="SynthPass123"')
        )
        patched_xml = patched_str.encode("utf-8")
        self.assertIn(b'name="TS_Enable" val="1"', patched_xml)
        self.assertIn(b'name="Lan_Enable" val="1"', patched_xml)
        self.assertIn(b'name="Wan_Enable" val="0"', patched_xml)
        self.assertIn(b'name="ServIPMode" val="1"', patched_xml)

        patched_blob = zte_cfg.encode(patched_xml, found_key, found_iv, chunk)
        report, decoded_xml = zte_cfg.roundtrip_report(patched_blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr7011")
        self.assertEqual(report["support_tier"], "full")
        self.assertTrue(report["qd_boot_platform"])
        self.assertEqual(report["autostart_mode"], "qduu")
        self.assertEqual(report["key"], "SR7010Key80718010")
        self.assertEqual(report["iv"], "SR7010Iv80718010")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(decoded_xml, patched_xml)

        # Pinned be5100 rejects SR7011 container, and pinned sr7011 rejects BE5100 container.
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(patched_blob, profile_id="be5100")
        be5100_key, be5100_iv = zte_cfg.profile_by_id("be5100")["keys"][0]
        be5100_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, be5100_key, be5100_iv, 65536)
        be5100_report, _ = zte_cfg.roundtrip_report(be5100_blob, profile_id="be5100")
        self.assertFalse(be5100_report["qd_boot_platform"])
        self.assertEqual(be5100_report["autostart_mode"], "plugininfo")
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(be5100_blob, profile_id="sr7011")


class SR1010ContainerRoundTripTests(unittest.TestCase):
    def test_sr1010_profile_lookup_and_key_isolation(self):
        sr1010 = zte_cfg.profile_by_id("sr1010")
        self.assertIsNotNone(sr1010)
        self.assertEqual(sr1010["board_type"], "SR1010")
        self.assertEqual(sr1010["aliases"], ["SR1010_P", "星云MAX", "NebulaMax"])
        self.assertEqual(zte_cfg.profile_by_board_or_model("NebulaMax")["id"], "sr1010")
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXSLC SR1010_P")["id"], "sr1010")
        self.assertEqual(sr1010["firmware_min"], "V1.0.0.2B7.8000")
        self.assertEqual(sr1010["chunk_size"], 65536)
        self.assertEqual(
            sr1010["keys"],
            [("SR1010Key05100001", "SR1010Iv05100001")],
        )
        self.assertEqual(zte_cfg._support_tier(sr1010), "full")
        self.assertEqual(zte_cfg._autostart_mode(sr1010), "plugininfo")
        self.assertFalse(sr1010.get("no_plugin_platform"))
        self.assertFalse(sr1010.get("lite_platform"))
        self.assertFalse(sr1010.get("qd_boot_platform"))

        be5100 = zte_cfg.profile_by_id("be5100")
        self.assertNotIn(
            ("SR1010Key05100001", "SR1010Iv05100001"),
            be5100["keys"],
        )
        self.assertIn(
            ("SR1010Key05100001", "SR1010Iv05100001"),
            zte_cfg.keys_for_profile(None),
        )

        for model, board in [
            ("", "SR1010"),
            ("ZXSLC SR1010", ""),
            ("ZXSLC SR1010-test", ""),
            ("ZXSLC SR1010_P", ""),
            ("SR1010_P", ""),
            ("ZXSLC SR1010_P-test", ""),
            ("星云 MAX", ""),
            ("星云 MAX PoE", ""),
            ("中兴星云 MAX", ""),
            ("星云MAX", ""),
            ("中兴星云MAX", ""),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "sr1010", (model, board))

        for model, board in [
            ("SR1010A", ""),
            ("SR1010_X", ""),
            ("ZXSLC SR1010_X", ""),
            ("", "SR1010A"),
            ("星云 MAX / ZXSLC SR1010A", ""),
            ("星云MAX / ZXSLC SR1010A", ""),
            ("星云MAX2", ""),
        ]:
            self.assertIsNone(zte_cfg.profile_by_board_or_model(model, board), (model, board))

        self.assertEqual(
            zte_cfg.profile_by_board_or_model("星云MAX / ZXSLC SR7410", "")["id"],
            "sr7410",
        )

        self.assertEqual(zte_cfg.profile_by_key("SR1010Key05100001")["id"], "sr1010")
        self.assertTrue(zte_cfg.profile_accepts_key(sr1010, "SR1010Key05100001"))
        self.assertFalse(zte_cfg.profile_accepts_key(be5100, "SR1010Key05100001"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr1010, "SR7110Key80718010"))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.2B7.8000", sr1010["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.2B6.8000", sr1010["firmware_min"]))

    def test_sr1010_auto_discover_and_roundtrip_report(self):
        sr1010 = zte_cfg.profile_by_id("sr1010")
        key_str, iv_str = sr1010["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, sr1010["chunk_size"])

        self.assertEqual(zte_cfg.discover_key(blob), (key_str, iv_str))
        self.assertEqual(zte_cfg.discover_key(blob, profile_id="sr1010"), (key_str, iv_str))

        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr1010")
        self.assertEqual(report["support_tier"], "full")
        self.assertEqual(report["autostart_mode"], "plugininfo")
        self.assertFalse(report["no_plugin_platform"])
        self.assertFalse(report["lite_platform"])
        self.assertFalse(report["qd_boot_platform"])
        self.assertEqual(report["key"], "SR1010Key05100001")
        self.assertEqual(report["iv"], "SR1010Iv05100001")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(decoded_xml, SYNTHETIC_STOCK_XML)

        pinned_report, _ = zte_cfg.roundtrip_report(blob, profile_id="sr1010")
        self.assertTrue(pinned_report["byte_identical"])
        self.assertEqual(pinned_report["profile_id"], "sr1010")

        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="be5100")

        be_key, be_iv = zte_cfg.profile_by_id("be5100")["keys"][0]
        be_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, be_key, be_iv, 65536)
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(be_blob, profile_id="sr1010")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn("sr1010\tSR1010\tV1.0.0.2B7.8000\t星云 MAX / ZXSLC SR1010\tfull", buf.getvalue())


class SR6110ContainerRoundTripTests(unittest.TestCase):
    def test_sr6110_profile_lookup_and_key_isolation(self):
        sr6110 = zte_cfg.profile_by_id("sr6110")
        self.assertIsNotNone(sr6110)
        self.assertEqual(sr6110["board_type"], "SR6110")
        self.assertEqual(sr6110["aliases"], ["AX3000Pro+", "AX3000 Pro+", "巡天AX3000Pro+"])
        self.assertEqual(sr6110["firmware_min"], "V1.0.0.5B7.8000")
        self.assertEqual(sr6110["chunk_size"], 65536)
        self.assertEqual(
            sr6110["keys"],
            [("SR6110Key80618010", "SR6110Iv80618010")],
        )
        self.assertEqual(zte_cfg._support_tier(sr6110), "lite_beta")
        self.assertEqual(zte_cfg._autostart_mode(sr6110), "owdpts")
        self.assertTrue(sr6110.get("no_plugin_platform"))
        self.assertTrue(sr6110.get("lite_platform"))
        self.assertFalse(sr6110.get("qd_boot_platform"))

        be5100 = zte_cfg.profile_by_id("be5100")
        e2631 = zte_cfg.profile_by_id("e2631")
        self.assertNotIn(("SR6110Key80618010", "SR6110Iv80618010"), be5100["keys"])
        self.assertIn(("SR6110Key80618010", "SR6110Iv80618010"), zte_cfg.keys_for_profile(None))

        for model, board in [
            ("", "SR6110"),
            ("ZXSLC SR6110", ""),
            ("ZXSLC SR6110-test", ""),
            ("AX3000 Pro+", ""),
            ("中兴巡天 AX3000 Pro+", ""),
            ("AX3000Pro+", ""),
            ("巡天AX3000Pro+", ""),
            ("中兴巡天AX3000Pro+", ""),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "sr6110", (model, board))

        for model, board in [
            ("SR6110A", ""),
            ("", "SR6110A"),
            ("AX3000 Pro+ / ZXSLC SR6110A", ""),
            ("AX3000Pro+ / ZXSLC SR6110A", ""),
        ]:
            self.assertIsNone(zte_cfg.profile_by_board_or_model(model, board), (model, board))

        # Plain AX3000 stays mapped to e2631 (must never collide with sr6110).
        self.assertEqual(zte_cfg.profile_by_board_or_model("AX3000", "")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXHN E2631", "")["id"], "e2631")
        self.assertEqual(
            zte_cfg.profile_by_board_or_model("AX3000Pro+ / ZXSLC SR7410", "")["id"],
            "sr7410",
        )

        self.assertEqual(zte_cfg.profile_by_key("SR6110Key80618010")["id"], "sr6110")
        self.assertTrue(zte_cfg.profile_accepts_key(sr6110, "SR6110Key80618010"))
        self.assertFalse(zte_cfg.profile_accepts_key(be5100, "SR6110Key80618010"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631, "SR6110Key80618010"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6110, "E2631Key13515211"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6110, "SR7110Key80718010"))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.5B7.8000", sr6110["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.5B6.8000", sr6110["firmware_min"]))

    def test_sr6110_auto_discover_and_roundtrip_report(self):
        sr6110 = zte_cfg.profile_by_id("sr6110")
        key_str, iv_str = sr6110["keys"][0]
        blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, key_str, iv_str, sr6110["chunk_size"])

        self.assertEqual(zte_cfg.discover_key(blob), (key_str, iv_str))
        self.assertEqual(zte_cfg.discover_key(blob, profile_id="sr6110"), (key_str, iv_str))

        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr6110")
        self.assertEqual(report["support_tier"], "lite_beta")
        self.assertEqual(report["autostart_mode"], "owdpts")
        self.assertTrue(report["no_plugin_platform"])
        self.assertTrue(report["lite_platform"])
        self.assertFalse(report["qd_boot_platform"])
        self.assertEqual(report["key"], "SR6110Key80618010")
        self.assertEqual(report["iv"], "SR6110Iv80618010")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(decoded_xml, SYNTHETIC_STOCK_XML)

        pinned_report, _ = zte_cfg.roundtrip_report(blob, profile_id="sr6110")
        self.assertTrue(pinned_report["byte_identical"])
        self.assertEqual(pinned_report["profile_id"], "sr6110")

        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="be5100")
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="e2631")

        e26_key, e26_iv = zte_cfg.profile_by_id("e2631")["keys"][0]
        e26_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, e26_key, e26_iv, 65536)
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(e26_blob, profile_id="sr6110")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn(
            "sr6110\tSR6110\tV1.0.0.5B7.8000\tAX3000 Pro+ / ZXSLC SR6110\tlite_beta",
            buf.getvalue(),
        )


class SR6211ContainerRoundTripTests(unittest.TestCase):
    def test_sr6211_profile_lookup_and_key_isolation(self):
        p = zte_cfg.profile_by_id("sr6211")
        self.assertIsNotNone(p)
        self.assertEqual(p["board_type"], "SR6211")
        self.assertEqual(p["aliases"], ["AX5400Pro+", "AX5400 Pro+", "中兴AX5400Pro+"])
        self.assertEqual(p["firmware_min"], "V1.0.0.7B6.8000")
        self.assertEqual(p["chunk_size"], 65536)
        self.assertEqual(p["keys"], [("SR6211Key18416211", "SR6211Iv18416211")])
        self.assertEqual(zte_cfg._support_tier(p), "lite_beta")
        self.assertEqual(zte_cfg._autostart_mode(p), "owdpts")
        self.assertTrue(p.get("no_plugin_platform"))
        self.assertTrue(p.get("lite_platform"))

        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXSLC SR6211", "")["id"], "sr6211")
        self.assertIsNone(zte_cfg.profile_by_board_or_model("", "type       : E3630V10a\n"))
        self.assertNotEqual((zte_cfg.profile_by_board_or_model("AX5400", "") or {}).get("id"), "sr6211")
        self.assertEqual(zte_cfg.profile_by_key("SR6211Key18416211")["id"], "sr6211")
        sr6110 = zte_cfg.profile_by_id("sr6110")
        self.assertFalse(zte_cfg.profile_accepts_key(p, sr6110["keys"][0][0]))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6110, p["keys"][0][0]))

    def test_sr6211_roundtrip_and_telnet_patch(self):
        xml = SYNTHETIC_STOCK_XML
        blob = zte_cfg.encode(xml, "SR6211Key18416211", "SR6211Iv18416211", 65536)
        report, decoded = zte_cfg.roundtrip_report(blob)
        self.assertEqual(decoded, xml)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr6211")
        self.assertEqual(report["support_tier"], "lite_beta")
        self.assertEqual(report["autostart_mode"], "owdpts")
        self.assertEqual(decoded, xml)

        pinned, _ = zte_cfg.roundtrip_report(blob, profile_id="sr6211")
        self.assertTrue(pinned["byte_identical"])
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="sr6110")

        edited = xml.replace(b'name="TS_Enable" val="0"', b'name="TS_Enable" val="1"')
        self.assertIn(b'name="TS_Enable" val="1"', edited)
        rt_blob = zte_cfg.encode(edited, "SR6211Key18416211", "SR6211Iv18416211", 65536)
        rt_report, rt_xml = zte_cfg.roundtrip_report(rt_blob, profile_id="sr6211")
        self.assertTrue(rt_report["byte_identical"])
        self.assertEqual(rt_xml, edited)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn(
            "sr6211\tSR6211\tV1.0.0.7B6.8000\tAX5400 Pro+ / ZXSLC SR6211\tlite_beta",
            buf.getvalue(),
        )


class SR6001TContainerRoundTripTests(unittest.TestCase):
    def test_sr6001t_profile_lookup_and_key_isolation(self):
        sr6001t = zte_cfg.profile_by_id("sr6001t")
        self.assertIsNotNone(sr6001t)
        self.assertEqual(sr6001t["board_type"], "SR6001T")
        self.assertEqual(sr6001t["aliases"], ["SR6001_T", "巡天青春版AX1500", "AX1500"])
        self.assertEqual(sr6001t["firmware_min"], "V1.0.0.4B3.8000")
        self.assertEqual(sr6001t["chunk_size"], 65536)
        self.assertEqual(
            sr6001t["keys"],
            [("SR6001Key80608001", "SR6001Iv80608001")],
        )
        self.assertEqual(zte_cfg._support_tier(sr6001t), "tier1_config")
        self.assertEqual(zte_cfg._autostart_mode(sr6001t), "none")
        self.assertTrue(sr6001t.get("no_plugin_platform"))
        self.assertFalse(sr6001t.get("lite_platform"))
        self.assertFalse(sr6001t.get("qd_boot_platform"))

        be5100 = zte_cfg.profile_by_id("be5100")
        e2631 = zte_cfg.profile_by_id("e2631")
        sr6110 = zte_cfg.profile_by_id("sr6110")
        self.assertNotIn(("SR6001Key80608001", "SR6001Iv80608001"), be5100["keys"])
        self.assertIn(("SR6001Key80608001", "SR6001Iv80608001"), zte_cfg.keys_for_profile(None))

        for model, board in [
            ("", "SR6001T"),
            ("", "SR6001_T"),
            ("ZXSLC SR6001_T", ""),
            ("ZXSLC SR6001_T-test", ""),
            ("SR6001T", ""),
            ("巡天青春版AX1500", ""),
            ("巡天青春版 AX1500", ""),
            ("中兴巡天青春版 AX1500", ""),
            ("AX1500", ""),
            ("巡天青春版 AX1500 / ZXSLC SR6001_T", ""),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "sr6001t", (model, board))

        for model, board in [
            ("ZXSLC SR6001_X", ""),
            ("SR6001", ""),
            ("SR6001A", ""),
            ("SR6001_TA", ""),
            ("SR6001_T_X", ""),
            ("", "SR6001"),
            ("", "SR6001_X"),
            ("", "SR6001_T_X"),
            ("AX1500 / ZXSLC SR6001_X", ""),
        ]:
            self.assertIsNone(zte_cfg.profile_by_board_or_model(model, board), (model, board))

        self.assertEqual(
            zte_cfg.profile_by_board_or_model("AX1500 / ZXSLC SR7410", "")["id"],
            "sr7410",
        )

        self.assertEqual(zte_cfg.profile_by_key("SR6001Key80608001")["id"], "sr6001t")
        self.assertTrue(zte_cfg.profile_accepts_key(sr6001t, "SR6001Key80608001"))
        self.assertFalse(zte_cfg.profile_accepts_key(be5100, "SR6001Key80608001"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631, "SR6001Key80608001"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6110, "SR6001Key80608001"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6001t, "SR7110Key80718010"))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.4B3.8000", sr6001t["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.4B2.8000", sr6001t["firmware_min"]))

    def test_sr6001t_auto_discover_and_roundtrip_report(self):
        sr6001t = zte_cfg.profile_by_id("sr6001t")
        key_str, iv_str = sr6001t["keys"][0]
        xml = SYNTHETIC_STOCK_XML.replace(
            b"</DB>",
            b'<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6001_T"/></Row></Tbl></DB>',
        )
        blob = zte_cfg.encode(xml, key_str, iv_str, sr6001t["chunk_size"])

        self.assertEqual(zte_cfg.discover_key(blob), (key_str, iv_str))
        self.assertEqual(zte_cfg.discover_key(blob, profile_id="sr6001t"), (key_str, iv_str))

        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr6001t")
        self.assertEqual(report["support_tier"], "tier1_config")
        self.assertEqual(report["autostart_mode"], "none")
        self.assertTrue(report["no_plugin_platform"])
        self.assertFalse(report["lite_platform"])
        self.assertFalse(report["qd_boot_platform"])
        self.assertEqual(report["key"], "SR6001Key80608001")
        self.assertEqual(report["iv"], "SR6001Iv80608001")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(decoded_xml, xml)

        pinned_report, _ = zte_cfg.roundtrip_report(blob, profile_id="sr6001t")
        self.assertTrue(pinned_report["byte_identical"])
        self.assertEqual(pinned_report["profile_id"], "sr6001t")

        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="be5100")
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="sr6110")

        be_key, be_iv = zte_cfg.profile_by_id("be5100")["keys"][0]
        be_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, be_key, be_iv, 65536)
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(be_blob, profile_id="sr6001t")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn(
            "sr6001t\tSR6001T\tV1.0.0.4B3.8000\t巡天青春版 AX1500 / ZXSLC SR6001_T\ttier1_config",
            buf.getvalue(),
        )


class E2631TContainerRoundTripTests(unittest.TestCase):
    def test_e2631t_profile_lookup_and_key_isolation(self):
        e2631t = zte_cfg.profile_by_id("e2631t")
        self.assertIsNotNone(e2631t)
        self.assertEqual(e2631t["board_type"], "E2631T")
        self.assertEqual(e2631t["aliases"], ["E2631_T", "巡天AX3000T", "AX3000T"])
        self.assertEqual(e2631t["firmware_min"], "V1.0.0.8B6.8000")
        self.assertEqual(e2631t["chunk_size"], 65536)
        self.assertEqual(
            e2631t["keys"],
            [("E2631Key80268031", "E2631Iv80268031")],
        )
        self.assertEqual(zte_cfg._support_tier(e2631t), "tier1_config")
        self.assertEqual(zte_cfg._autostart_mode(e2631t), "none")
        self.assertTrue(e2631t.get("no_plugin_platform"))
        self.assertFalse(e2631t.get("lite_platform"))
        self.assertFalse(e2631t.get("qd_boot_platform"))

        be5100 = zte_cfg.profile_by_id("be5100")
        e2631 = zte_cfg.profile_by_id("e2631")
        sr6001t = zte_cfg.profile_by_id("sr6001t")
        self.assertNotIn(("E2631Key80268031", "E2631Iv80268031"), be5100["keys"])
        self.assertIn(("E2631Key80268031", "E2631Iv80268031"), zte_cfg.keys_for_profile(None))

        for model, board in [
            ("", "E2631T"),
            ("", "E2631_T"),
            ("ZXHN E2631_T", ""),
            ("ZXHN E2631_T-test", ""),
            ("E2631T", ""),
            ("巡天AX3000T", ""),
            ("巡天 AX3000T", ""),
            ("中兴巡天 AX3000T", ""),
            ("AX3000T", ""),
            ("巡天 AX3000T / ZXHN E2631_T", ""),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "e2631t", (model, board))

        # Non-collision with e2631 (ZXHN E2631 / E1630 / AX3000).
        for model, board in [
            ("ZXHN E2631", ""),
            ("E2631", ""),
            ("AX3000", ""),
            ("", "E1630"),
            ("", "E2631"),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "e2631", (model, board))

        for model, board in [
            ("ZXHN E2631_X", ""),
            ("E2631A", ""),
            ("E2631_TA", ""),
            ("E2631_T_X", ""),
            ("", "E2631_X"),
            ("", "E2631_T_X"),
            ("AX3000T / ZXHN E2631_X", ""),
        ]:
            self.assertIsNone(zte_cfg.profile_by_board_or_model(model, board), (model, board))

        self.assertEqual(
            zte_cfg.profile_by_board_or_model("AX3000T / ZXSLC SR7410", "")["id"],
            "sr7410",
        )

        self.assertEqual(zte_cfg.profile_by_key("E2631Key80268031")["id"], "e2631t")
        self.assertEqual(zte_cfg.profile_by_key("E2631Key13515211")["id"], "e2631")
        self.assertTrue(zte_cfg.profile_accepts_key(e2631t, "E2631Key80268031"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631t, "E2631Key13515211"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631, "E2631Key80268031"))
        self.assertTrue(zte_cfg.profile_accepts_key(e2631, "E2631Key13515211"))
        self.assertFalse(zte_cfg.profile_accepts_key(be5100, "E2631Key80268031"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6001t, "E2631Key80268031"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631t, "SR7110Key80718010"))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.8B6.8000", e2631t["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.8B5.8000", e2631t["firmware_min"]))

    def test_e2631t_auto_discover_and_roundtrip_report(self):
        e2631t = zte_cfg.profile_by_id("e2631t")
        key_str, iv_str = e2631t["keys"][0]
        xml = SYNTHETIC_STOCK_XML.replace(
            b"</DB>",
            b'<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXHN E2631_T"/></Row></Tbl></DB>',
        )
        blob = zte_cfg.encode(xml, key_str, iv_str, e2631t["chunk_size"])

        self.assertEqual(zte_cfg.discover_key(blob), (key_str, iv_str))
        self.assertEqual(zte_cfg.discover_key(blob, profile_id="e2631t"), (key_str, iv_str))

        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "e2631t")
        self.assertEqual(report["support_tier"], "tier1_config")
        self.assertEqual(report["autostart_mode"], "none")
        self.assertTrue(report["no_plugin_platform"])
        self.assertFalse(report["lite_platform"])
        self.assertFalse(report["qd_boot_platform"])
        self.assertEqual(report["key"], "E2631Key80268031")
        self.assertEqual(report["iv"], "E2631Iv80268031")
        self.assertEqual(report["chunk_size"], 65536)
        self.assertEqual(decoded_xml, xml)

        pinned_report, _ = zte_cfg.roundtrip_report(blob, profile_id="e2631t")
        self.assertTrue(pinned_report["byte_identical"])
        self.assertEqual(pinned_report["profile_id"], "e2631t")

        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="be5100")
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(blob, profile_id="e2631")

        e26_key, e26_iv = zte_cfg.profile_by_id("e2631")["keys"][0]
        e26_blob = zte_cfg.encode(SYNTHETIC_STOCK_XML, e26_key, e26_iv, 65536)
        with self.assertRaises(ValueError):
            zte_cfg.discover_key(e26_blob, profile_id="e2631t")

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn(
            "e2631t\tE2631T\tV1.0.0.8B6.8000\t巡天 AX3000T / ZXHN E2631_T\ttier1_config",
            buf.getvalue(),
        )

    def test_sr7115_shared_e3710p_and_synthetic_roundtrip(self):
        sr7115 = zte_cfg.profile_by_id("sr7115")
        be5100 = zte_cfg.profile_by_id("be5100")
        sr7110 = zte_cfg.profile_by_id("sr7110")
        self.assertIsNotNone(sr7115)
        self.assertEqual(sr7115["board_type"], "SR7115")
        self.assertEqual(sr7115["shared_board_types"], ["E3710P"])
        self.assertTrue(sr7115["declared_keys_only"])
        self.assertEqual(sr7115["keys"], [be5100["keys"][0]])
        self.assertEqual(zte_cfg._support_tier(sr7115), "full")
        self.assertEqual(zte_cfg._autostart_mode(sr7115), "plugininfo")

        cases = [
            ("ZXSLC SR7115", "", "sr7115"),
            ("晴天 BE5100 Pro+", "", "sr7115"),
            ("晴天BE5100Pro+", "", "sr7115"),
            ("晴天 BE5100 Pro+", "type : E3710P\n", "sr7115"),
            ("晴天BE5100Pro+", "E3710P", "sr7115"),
            ("晴天 BE5100 Pro+ / ZXSLC SR7115", "", "sr7115"),
            ("ZXSLC SR7115", "type : E3710P\n", "sr7115"),
            ("ZXSLC SR7110", "type : E3710P\n", "sr7110"),
            ("", "E3710P", "sr7110"),
            ("", "SR7115", "sr7115"),
            ("巡天 BE5100 Pro+", "", "sr7110"),
        ]
        for model, board, want_id in cases:
            with self.subTest(model=model, board=board):
                got = zte_cfg.profile_by_board_or_model(model, board)
                self.assertIsNotNone(got)
                self.assertEqual(got["id"], want_id)
        self.assertIsNone(zte_cfg.profile_by_board_or_model("中兴晴天 BE5100", ""))
        self.assertIsNone(zte_cfg.profile_by_board_or_model("中兴晴天 BE5100 Pro+ Max", ""))

        self.assertTrue(zte_cfg.profile_accepts_key(sr7115, be5100["keys"][0][0]))
        self.assertTrue(zte_cfg.profile_accepts_shared_board_type(sr7115, "type : E3710P\n"))
        self.assertFalse(zte_cfg.profile_accepts_shared_board_type(sr7115, "E3710P / SR7100"))
        for kp in be5100["keys"][1:]:
            self.assertFalse(zte_cfg.profile_accepts_key(sr7115, kp[0]), kp)
        self.assertEqual(zte_cfg.profile_by_key(be5100["keys"][0][0])["id"], "be5100")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.4B8.8000", sr7115["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.3B7.8000", sr7115["firmware_min"]))
        self.assertEqual(sr7110["id"], "sr7110")

        xml = (
            b'<DB><Tbl name="DevInfo" RowCount="1"><Row No="0">'
            b'<DM name="ModelName" val="ZXSLC SR7115"/><DM name="HostName" val="ZXSLC SR7115-000000"/>'
            b'</Row></Tbl><Tbl name="TelnetCfg" RowCount="1"><Row No="0">'
            b'<DM name="TS_Enable" val="0"/><DM name="Lan_Enable" val="0"/><DM name="Wan_Enable" val="0"/>'
            b'<DM name="TS_UPwd" val=""/>'
            b'</Row></Tbl></DB>'
        )
        k, iv = sr7115["keys"][0]
        blob = zte_cfg.encode(xml, k, iv, sr7115["chunk_size"])
        rep, dec = zte_cfg.roundtrip_report(blob, profile_id="auto")
        self.assertTrue(rep["byte_identical"])
        self.assertEqual(rep["profile_id"], "sr7115")
        self.assertEqual(rep["support_tier"], "full")
        self.assertEqual(dec, xml)
        rep_pin, _ = zte_cfg.roundtrip_report(blob, profile_id="sr7115")
        self.assertEqual(rep_pin["profile_id"], "sr7115")

    def test_sr6105_profile_shared_key_and_e1630_disambiguation(self):
        sr6105 = zte_cfg.profile_by_id("sr6105")
        e2631 = zte_cfg.profile_by_id("e2631")
        self.assertIsNotNone(sr6105)
        self.assertEqual(sr6105["board_type"], "SR6105")
        self.assertEqual(sr6105["shared_board_types"], ["E1630"])
        self.assertEqual(sr6105["firmware_min"], "V1.0.0.6B5.8000")
        self.assertEqual(zte_cfg._support_tier(sr6105), "lite_beta")
        self.assertEqual(zte_cfg._autostart_mode(sr6105), "owdpts")
        self.assertTrue(sr6105.get("declared_keys_only"))
        self.assertEqual(sr6105["keys"], [("E2631Key13515211", "E2631Iv13515211")])

        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXSLC SR6105", "")["id"], "sr6105")
        self.assertEqual(
            zte_cfg.profile_by_board_or_model("ZXSLC SR6105", "type : E1630\n")["id"],
            "sr6105",
        )
        self.assertEqual(zte_cfg.profile_by_board_or_model("", "type : E1630\n")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZTE Router", "type : E1630\n")["id"], "e2631")
        self.assertIsNone(zte_cfg.profile_by_board_or_model("ZXHN E1630", "type : E1630\n"))
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXHN E2631", "type : E1630\n")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXSLC SR7410", "type : E1630\n")["id"], "e2631")
        self.assertTrue(zte_cfg.profile_accepts_shared_board_type(sr6105, "type : E1630\n"))
        self.assertFalse(zte_cfg.profile_accepts_shared_board_type(sr6105, "E1630 / SR7410"))
        self.assertTrue(zte_cfg.profile_accepts_key(sr6105, "E2631Key13515211"))
        self.assertFalse(zte_cfg.profile_accepts_key(sr6105, "SR6105Key13515211"))
        self.assertEqual(zte_cfg.profile_by_key("E2631Key13515211")["id"], "e2631")
        self.assertTrue(zte_cfg.firmware_supported("V1.0.0.6B5.8000", sr6105["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.6B4.8000", sr6105["firmware_min"]))

        key_str, iv_str = sr6105["keys"][0]
        xml = SYNTHETIC_STOCK_XML.replace(
            b"</DB>",
            b'<Tbl name="DevInfo"><Row No="0"><DM name="ModelName" val="ZXSLC SR6105"/><DM name="Description" val="ZTE E2631"/><DM name="ProductClass" val="ZXSLC SR6105"/></Row></Tbl></DB>',
        )
        blob = zte_cfg.encode(xml, key_str, iv_str, sr6105["chunk_size"])
        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "sr6105")
        self.assertEqual(report["support_tier"], "lite_beta")
        self.assertEqual(report["autostart_mode"], "owdpts")
        self.assertEqual(decoded_xml, xml)
        self.assertTrue(zte_cfg.profile_accepts_key(e2631, key_str))

    def test_e2633_profile_shared_e1630_and_3seg_firmware(self):
        e2633 = zte_cfg.profile_by_id("e2633")
        e2631 = zte_cfg.profile_by_id("e2631")
        self.assertIsNotNone(e2633)
        self.assertEqual(e2633["board_type"], "E2633")
        self.assertEqual(e2633["shared_board_types"], ["E1630"])
        self.assertEqual(e2633["firmware_min"], "V1.0.9")
        self.assertEqual(zte_cfg._support_tier(e2633), "lite_beta")
        self.assertEqual(zte_cfg._autostart_mode(e2633), "plugindaemon")
        self.assertTrue(e2633.get("no_plugin_platform"))
        self.assertTrue(e2633.get("lite_platform"))
        self.assertTrue(e2633.get("telnet_port_enable"))
        self.assertEqual(e2633["keys"], [("E2633Key0238002E", "E2633Iv0238002E")])

        for model, board in [
            ("ZXHN E2633", ""),
            ("ZXHN E2633", "type : E1630\n"),
            ("E2633_YD_UBUS", ""),
            ("", "E2633"),
        ]:
            hit = zte_cfg.profile_by_board_or_model(model, board)
            self.assertIsNotNone(hit, (model, board))
            self.assertEqual(hit["id"], "e2633", (model, board))

        self.assertEqual(zte_cfg.profile_by_board_or_model("", "type : E1630\n")["id"], "e2631")
        self.assertEqual(zte_cfg.profile_by_board_or_model("ZXHN E2631", "type : E1630\n")["id"], "e2631")
        self.assertTrue(zte_cfg.profile_accepts_shared_board_type(e2633, "type : E1630\n"))
        self.assertTrue(zte_cfg.profile_accepts_key(e2633, "E2633Key0238002E"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2633, "E2631Key13515211"))
        self.assertFalse(zte_cfg.profile_accepts_key(e2631, "E2633Key0238002E"))
        self.assertEqual(zte_cfg.profile_by_key("E2633Key0238002E")["id"], "e2633")

        # 3-segment firmware comparisons are isolated from 4-segment retail versions.
        self.assertTrue(zte_cfg.firmware_supported("V1.0.9", e2633["firmware_min"]))
        self.assertTrue(zte_cfg.firmware_supported("V1.0.10", e2633["firmware_min"]))
        self.assertTrue(zte_cfg.firmware_supported("V1.1.0", e2633["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.8", e2633["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.0.8B8.8000", e2633["firmware_min"]))
        self.assertFalse(zte_cfg.firmware_supported("V1.0.9", e2631["firmware_min"]))

        key_str, iv_str = e2633["keys"][0]
        xml = SYNTHETIC_STOCK_XML
        blob = zte_cfg.encode(xml, key_str, iv_str, e2633["chunk_size"])
        report, decoded_xml = zte_cfg.roundtrip_report(blob)
        self.assertTrue(report["byte_identical"])
        self.assertEqual(report["profile_id"], "e2633")
        self.assertEqual(report["support_tier"], "lite_beta")
        self.assertEqual(report["autostart_mode"], "plugindaemon")
        self.assertEqual(decoded_xml, xml)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = zte_cfg.main(["--list-profiles"])
        self.assertEqual(rc, 0)
        self.assertIn(
            "e2633\tE2633\tV1.0.9\tAX3000 / ZXHN E2633\tlite_beta",
            buf.getvalue(),
        )


if __name__ == "__main__":
    unittest.main()
