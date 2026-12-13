"""NETTODAT parsing, masked updates and catalog boundaries."""

import unittest

from src.coding import BLOCKS, BLOCK_BY_DID, NettoEntry, format_nettodat, merge_block, parse_nettodat
from src.custom_coding import CUSTOM_CODING_DID, DEFAULT_RECORD


class NettodatTests(unittest.TestCase):
    def test_complete_trace_roundtrip(self):
        blocks = {block.did: bytes((index * 7) & 0xFF for index in range(block.length)) for block in BLOCKS}
        text = format_nettodat(blocks)
        self.assertTrue(text.startswith("B 00300000,0010,"))
        self.assertIn("B 00300130,0003,", text)
        self.assertIn("B 003C0F00,0004,", text)
        self.assertEqual(len(parse_nettodat(text)), 264)
        for entry in parse_nettodat(text):
            self.assertEqual(entry.value, blocks[entry.address >> 8][entry.address & 0xFF])
            self.assertEqual(entry.mask, 0xFF)

    def test_partial_masks_preserve_data_and_fix_checksum(self):
        original = b"\x00\xaa" + bytes(range(2, 18))
        entries = parse_nettodat("M 00300001,0001,03,01\r\nM 00300001,0001,04,04\r\n")
        updated = merge_block(BLOCK_BY_DID[0x3000], original, entries)
        self.assertEqual(updated[1], 0xAD)
        self.assertEqual(updated[2:], original[2:])
        checksum = 0
        for value in updated:
            checksum ^= value
        self.assertEqual(checksum, 0)
        self.assertEqual(original[1], 0xAA)

    def test_optional_custom_record_keeps_stock_trace_unchanged(self):
        blocks = {block.did: bytes(block.length) for block in BLOCKS}
        stock = format_nettodat(blocks)
        self.assertNotIn("003F00", stock)
        blocks[CUSTOM_CODING_DID] = DEFAULT_RECORD
        extended = format_nettodat(blocks)
        self.assertEqual(extended, stock + "B 003F0000,0007,45,43,01,00,00,07,00\r\n")
        self.assertEqual(len(parse_nettodat(extended)), 271)
        with self.assertRaisesRegex(ValueError, "Invalid length"):
            format_nettodat({**blocks, CUSTOM_CODING_DID: bytes(6)})

    def test_metadata_keeps_its_own_layout(self):
        block = BLOCK_BY_DID[0x3C03]
        self.assertEqual(
            merge_block(block, b"\x11\x22\x33\x44\x55", [NettoEntry(0x3C0301, 0xFF, 0x66)]), b"\x11\x66\x33\x44\x55"
        )
        valid = merge_block(BLOCK_BY_DID[0x3C0F], b"\x00\x06\x0a\x00", [NettoEntry(0x3C0F02, 0xFF, 0x0B)])
        self.assertEqual(valid, b"\x0d\x06\x0b\x00")

    def test_rejects_bad_files_before_any_device_access(self):
        for text in (
            "",
            "B 00300000,0002,FF",
            "B 00300000,0001,FFFF",
            "B 00300000,0000,FF",
            "B 00300000,0001,GG",
            "B 00300012,0001,FF",
            "B 00310700,0001,FF",
            "B 003F0007,0001,FF",
            "B 00000000,0001,FF",
            "M 00300001,0001,01,00\nM 00300001,0001,01,01",
            "M 00300001,0002,01,00",
            "B FFFFFFFF,0002,FF,FF",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_nettodat(text)


if __name__ == "__main__":
    unittest.main()
