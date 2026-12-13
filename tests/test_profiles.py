"""Generation identification and raw dump address mapping."""

import unittest

from src.profiles import profile_from_reference


class ProfileTests(unittest.TestCase):
    def test_reference_marker_at_bytes_four_to_seven(self):
        for reference, chip, generation in (
            (b"0109N21", "M90F394H", 1),
            (b"0101LV0", "M90F395H", 2),
            (b"0101CV0", "M90F395HA", 3),
        ):
            with self.subTest(reference=reference):
                profile = profile_from_reference(reference * 3)
                self.assertEqual(profile.chip, chip)
                self.assertEqual(profile.generation, generation)

    def test_unknown_reference_does_not_guess_from_size(self):
        with self.assertRaisesRegex(ValueError, "Unknown cluster hardware reference"):
            profile_from_reference(b"0101XYZ")
        with self.assertRaisesRegex(ValueError, "incomplete"):
            profile_from_reference(b"N21")

    def test_gen1_preserves_hole_and_bootloader(self):
        profile = profile_from_reference(b"0109N21")
        image = b"A" * 0x30000 + b"B" * 0x2A000 + b"C" * 0x6000
        self.assertEqual(profile.segments(image), [(0xF90000, b"A" * 0x30000), (0xFD0000, b"B" * 0x2A000)])

    def test_gen2_and_gen3_preserve_both_bootloader_areas(self):
        image = b"A" * 0x3A000 + b"B" * 0x2000 + b"C" * 0x40000 + b"D" * 0x4000
        for reference in (b"0101LV0", b"0101CV0"):
            with self.subTest(reference=reference):
                profile = profile_from_reference(reference)
                self.assertEqual(profile.segments(image), [(0xF80000, b"A" * 0x3A000), (0xFBC000, b"C" * 0x40000)])


if __name__ == "__main__":
    unittest.main()
