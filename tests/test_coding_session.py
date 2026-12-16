"""Coding uses acknowledged normal diagnostic jobs and complete-block readback."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from src.coding import BLOCKS, CodingSession, parse_nettodat, save_coding
from src.custom_coding import DEFAULT_RECORD, CustomCoding, encode_custom_coding, format_custom_coding


class CodingPeer:
    def __init__(self, custom=False):
        self.blocks = {block.did: bytes(block.length) for block in BLOCKS}
        if custom:
            self.blocks[0x3F00] = DEFAULT_RECORD
        self.index = b"\x06"
        self.requests = []
        self.rejected = None
        self.corrupt_write = False
        self.corrupt_reset = False

    def request(self, payload, **kwargs):
        self.requests.append(payload)
        if payload == b"\x1a\x9b":
            return b"\x5a\x9b" + self.index
        if payload == b"\x22\x25\x01":
            return bytes.fromhex("62 25 01 40 80 02")
        if payload[:1] == b"\x22":
            did = int.from_bytes(payload[1:3], "big")
            return b"\x62" + payload[1:3] + self.blocks[did] if did in self.blocks else b"\x7f\x22\x10"
        if payload[:1] == b"\x2e":
            if self.rejected is not None:
                return bytes([0x7F, 0x2E, self.rejected])
            did = int.from_bytes(payload[1:3], "big")
            if not self.corrupt_write:
                self.blocks[did] = payload[3:]
            return b"\x6e" + payload[1:3]
        if payload == b"\x11\x01":
            if self.corrupt_reset:
                self.blocks[0x3000] = bytes(18)
            return b"\x51"
        raise AssertionError(f"Unexpected job {payload.hex()}")


class CodingSessionTests(unittest.TestCase):
    def session(self, peer):
        session = CodingSession(peer)
        session.wait_reload = lambda _: None
        return session

    def test_read_exports_stock_catalog_and_optional_native_extension(self):
        for custom in (False, True):
            peer = CodingPeer(custom)
            actual = self.session(peer).read()
            self.assertEqual(actual, peer.blocks)
            self.assertEqual(len(actual), 16 if custom else 15)
            self.assertTrue(all(request[0] in (0x1A, 0x22) for request in peer.requests))

    def test_optional_extension_does_not_hide_other_ecu_failures(self):
        peer = CodingPeer()
        original_request = peer.request

        def request(payload, **kwargs):
            if payload == b"\x22\x3f\x00":
                return b"\x7f\x22\x22"
            return original_request(payload, **kwargs)

        peer.request = request
        with self.assertRaisesRegex(RuntimeError, "NRC 0x22"):
            self.session(peer).read()

    def test_write_preserves_masks_and_checks_after_reset_before_completion(self):
        peer = CodingPeer(custom=True)
        progress = []
        session = CodingSession(peer, progress=lambda done, total: progress.append((done, total)))
        session.wait_reload = lambda _: None
        entries = parse_nettodat(
            "M 00300001,0001,01,01\r\n" + format_custom_coding(engine="dde509", transmission="gke194")
        )
        self.assertEqual(session.write(entries), 2)
        self.assertEqual(peer.blocks[0x3000], b"\x01\x01" + bytes(16))
        self.assertEqual(peer.blocks[0x3F00], bytes.fromhex("45 43 01 01 01 07 00"))
        reset = peer.requests.index(b"\x11\x01")
        self.assertEqual(peer.requests[reset + 1 :], [b"\x22\x30\x00", b"\x22\x3f\x00"])
        self.assertEqual(progress[-1], (3, 3))
        self.assertTrue(all(done < total for done, total in progress[:-1] if total))
        self.assertTrue(all(request[0] in (0x1A, 0x22, 0x2E, 0x11) for request in peer.requests))

    def test_fuel_switch_preserves_engine_boost_and_reserved_data_through_reset_readback(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=0xD7, reserved=0xA5))
        session = self.session(peer)
        for enabled, flags in ((True, 0xF7), (False, 0xD7)):
            with self.subTest(enabled=enabled):
                entries = parse_nettodat(format_custom_coding(fuel_content=enabled))
                self.assertEqual(session.write(entries), 1)
                self.assertEqual(
                    peer.blocks[0x3F00],
                    encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=flags, reserved=0xA5)),
                )
                reset = max(index for index, request in enumerate(peer.requests) if request == b"\x11\x01")
                self.assertEqual(peer.requests[reset + 1 :], [b"\x22\x3f\x00"])

    def test_converter_switch_keeps_fuel_boost_and_reserved_data_through_reset_readback(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=0xB7, reserved=0xA5))
        session = self.session(peer)
        for enabled, flags in ((True, 0xF7), (False, 0xB7)):
            with self.subTest(enabled=enabled):
                entries = parse_nettodat(format_custom_coding(converter_slip=enabled))
                self.assertEqual(session.write(entries), 1)
                self.assertEqual(
                    peer.blocks[0x3F00],
                    encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=flags, reserved=0xA5)),
                )
                reset = max(index for index, request in enumerate(peer.requests) if request == b"\x11\x01")
                self.assertEqual(peer.requests[reset + 1 :], [b"\x22\x3f\x00"])

    def test_upper_switch_keeps_other_features_and_reserved_data_through_reset_readback(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=0x77, reserved=0xA5))
        session = self.session(peer)
        for enabled, flags in ((True, 0xF7), (False, 0x77)):
            with self.subTest(enabled=enabled):
                entries = parse_nettodat(format_custom_coding(upper_bc=enabled))
                self.assertEqual(session.write(entries), 1)
                self.assertEqual(
                    peer.blocks[0x3F00],
                    encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=flags, reserved=0xA5)),
                )
                reset = max(index for index, request in enumerate(peer.requests) if request == b"\x11\x01")
                self.assertEqual(peer.requests[reset + 1 :], [b"\x22\x3f\x00"])

    def test_all_target_blocks_are_read_and_validated_before_the_first_write(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = bytes(6)
        entries = parse_nettodat("M 00300001,0001,01,01\n" + format_custom_coding(transmission="gke194"))
        with self.assertRaisesRegex(RuntimeError, "Invalid length"):
            self.session(peer).write(entries)
        self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))
        self.assertEqual(peer.blocks[0x3000], bytes(18))

    def test_unsupported_coding_index_and_custom_did_stop_before_writing(self):
        for index, text in ((b"\x07", "M 00300001,0001,01,01"), (b"\x06", format_custom_coding(coolant=False))):
            peer = CodingPeer()
            peer.index = index
            with self.subTest(index=index), self.assertRaises(RuntimeError):
                self.session(peer).write(parse_nettodat(text))
            self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))

    def test_missing_additional_block_is_identified_before_any_stock_write(self):
        for code in (0x10, 0x31):
            peer = CodingPeer()
            original_request = peer.request

            def request(payload, **kwargs):
                if payload == b"\x22\x3f\x00":
                    peer.requests.append(payload)
                    return bytes((0x7F, 0x22, code))
                return original_request(payload, **kwargs)

            peer.request = request
            entries = parse_nettodat("M 00300001,0001,01,01\n" + format_custom_coding(coolant=False))
            with (
                self.subTest(code=code),
                self.assertRaisesRegex(
                    RuntimeError, f"additional coding block 3F00.*NRC 0x{code:02X}.*No coding was written"
                ),
            ):
                self.session(peer).write(entries)
            self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))
            self.assertEqual(peer.blocks[0x3000], bytes(18))

    def test_invalid_additional_record_names_the_block_before_any_stock_write(self):
        peer = CodingPeer(custom=True)
        entries = parse_nettodat("M 00300001,0001,01,01\nB 003F0000,0007,00,00,00,00,00,00,00")
        with self.assertRaisesRegex(
            ValueError, "Coding block 3F00: Invalid custom coding record.*No coding was written"
        ):
            self.session(peer).write(entries)
        self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))
        self.assertEqual(peer.blocks[0x3F00], DEFAULT_RECORD)

    def test_ncs_export_from_erased_record_initializes_before_write_and_reload(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = b"\xff" * 7
        entries = parse_nettodat("B 003F0000,0007,FF,FF,FF,02,01,FF,FF")
        self.assertEqual(self.session(peer).write(entries), 1)
        self.assertEqual(peer.blocks[0x3F00], bytes.fromhex("BE 43 01 02 01 FF 00"))
        self.assertIn(b"\x2e\x3f\x00" + bytes.fromhex("BE 43 01 02 01 FF 00"), peer.requests)
        reset = peer.requests.index(b"\x11\x01")
        self.assertEqual(peer.requests[reset + 1 :], [b"\x22\x3f\x00"])

    def test_erased_export_preserves_active_reserved_and_unspecified_ecu_fields(self):
        peer = CodingPeer(custom=True)
        peer.blocks[0x3F00] = encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=7, reserved=0xA5))
        entries = parse_nettodat("B 003F0000,0007,FF,FF,FF,FF,FF,FF,FF")
        self.assertEqual(self.session(peer).write(entries), 0)
        self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))
        entries = parse_nettodat("B 003F0000,0007,FF,FF,FF,FF,FF,FD,FF")
        self.assertEqual(self.session(peer).write(entries), 1)
        self.assertEqual(
            peer.blocks[0x3F00], encode_custom_coding(CustomCoding(engine=2, transmission=1, flags=0xFD, reserved=0xA5))
        )

    def test_erased_export_does_not_accept_unknown_selected_ecu_values(self):
        peer = CodingPeer(custom=True)
        entries = parse_nettodat("B 003F0000,0007,FF,FF,FF,03,01,FF,FF")
        with self.assertRaisesRegex(ValueError, "Unknown engine ECU"):
            self.session(peer).write(entries)
        self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))

    def test_future_or_invalid_non_erased_header_is_not_silently_normalized(self):
        for marker, schema in ((0x44, 1), (0x43, 2), (0, 0), (0xFF, 1)):
            peer = CodingPeer(custom=True)
            entries = parse_nettodat(f"B 003F0000,0007,00,{marker:02X},{schema:02X},02,01,FF,00")
            with (
                self.subTest(marker=marker, schema=schema),
                self.assertRaisesRegex(ValueError, "Invalid custom coding record"),
            ):
                self.session(peer).write(entries)
            self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))

    def test_unchanged_coding_does_not_write_or_reset(self):
        peer = CodingPeer()
        self.assertEqual(self.session(peer).write(parse_nettodat("M 00300001,0001,01,00")), 0)
        self.assertFalse(any(request[0] in (0x2E, 0x11) for request in peer.requests))

    def test_reload_uses_the_ecu_reset_delay(self):
        peer = CodingPeer()
        session = CodingSession(peer)
        session.wait_reload = Mock()
        session.write(parse_nettodat("M 00300001,0001,01,01"))
        session.wait_reload.assert_called_once_with(2)

    def test_rejection_failed_readback_and_reload_never_report_success(self):
        for mode, text in (
            ("rejected", "NRC 0x40"),
            ("corrupt_write", "failed readback"),
            ("corrupt_reset", "after reload"),
        ):
            peer = CodingPeer()
            setattr(peer, mode, 0x40 if mode == "rejected" else True)
            progress = []
            session = CodingSession(peer, progress=lambda done, total: progress.append((done, total)))
            session.wait_reload = lambda _: None
            with self.subTest(mode=mode), self.assertRaisesRegex(RuntimeError, text):
                session.write(parse_nettodat("M 00300001,0001,01,01"))
            self.assertNotEqual(progress[-1], (2, 2))

    def test_interruption_stops_before_device_access(self):
        peer = CodingPeer()
        session = CodingSession(peer, interrupted=lambda: True)
        with self.assertRaisesRegex(RuntimeError, "Stopped"):
            session.read()
        self.assertEqual(peer.requests, [])

    def test_failed_file_replacement_preserves_existing_trace_and_removes_temporary_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "NETTODAT.TRC"
            path.write_bytes(b"existing trace")
            with patch.object(Path, "replace", side_effect=OSError("Read only")):
                with self.assertRaisesRegex(OSError, "Read only"):
                    save_coding(path, CodingPeer().blocks)
            self.assertEqual(path.read_bytes(), b"existing trace")
            self.assertEqual(list(path.parent.iterdir()), [path])


if __name__ == "__main__":
    unittest.main()
