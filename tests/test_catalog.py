"""AS2 parsing and key import without running WinKFP."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from Crypto.Cipher import DES3

from src import catalog
from src.authentication import encode_limbs
from simulation_key import SIMULATION_KEY

WRAPPING_KEY = bytes.fromhex("00112233445566778899AABBCCDDEEFF0F1E2D3C4B5A6978")


def record(name, marker=0x69):
    plaintext = b"\0\0\0\x10" + encode_limbs(SIMULATION_KEY.public.modulus)
    plaintext += b"\0\0\0\x10" + encode_limbs(SIMULATION_KEY.private_exponent)
    ciphertext = DES3.new(WRAPPING_KEY, DES3.MODE_ECB).encrypt(plaintext)
    return f"$K {name} {name[:2]}60AA01{bytes([marker]).hex()}{ciphertext.hex()}"


def catalog_file(root, records=None):
    text = "$L 3\n$V 1.00\n$G 1.00\n" + "\n".join(records or [record("KOMB60"), record("KOMBI6")]) + "\n"
    path = Path(root) / "SGIDC.AS2"
    path.write_text(text, encoding="ascii")
    return path


class CatalogTests(unittest.TestCase):
    def test_catalog_entries_and_metadata_are_parsed(self):
        with tempfile.TemporaryDirectory() as temporary:
            parsed = catalog.read_catalog(catalog_file(temporary))
        self.assertEqual(parsed.level, 3)
        self.assertEqual(parsed.version, "1.00")
        self.assertEqual(len(parsed.matching("KOMB60")), 1)
        self.assertEqual(len(parsed.matching("KOMBI6")), 1)
        self.assertEqual(parsed.matching("KOMB65"), ())

    def test_corrupt_or_unsupported_catalogs_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            for text in ("$L 2\n$K KOMB60 AA\n", "$L 3\nnonsense\n", "$L 3\n$K KOMB60 AA\n$K KOMB60 BB\n"):
                with self.subTest(text=text):
                    path = Path(temporary) / "catalog.as2"
                    path.write_text(text, encoding="ascii")
                    if text.count("$K KOMB60") == 2:
                        self.assertEqual(len(catalog.read_catalog(path).matching("KOMB60")), 2)
                    else:
                        with self.assertRaises(ValueError):
                            catalog.read_catalog(path)
            path = Path(temporary) / "catalog.as2"
            path.write_bytes(b"$L 3\n$K KOMB60 \xff\n")
            with self.assertRaisesRegex(ValueError, "ASCII"):
                catalog.read_catalog(path)

    def test_unknown_winkfp_never_reuses_the_analysed_offsets(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "winkfpt.exe"
            path.write_bytes(b"unknown binary")
            with self.assertRaisesRegex(ValueError, "not been analysed"):
                catalog.wrapping_key(path)

    def test_record_is_unwrapped_to_the_original_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            parsed = catalog.read_catalog(catalog_file(temporary))
        for family in ("KOMB60", "KOMBI6"):
            entry = parsed.matching(family)[0]
            self.assertEqual(catalog.unwrap_entry(entry.payload, WRAPPING_KEY), SIMULATION_KEY)

    def test_unwrap_rejects_corrupt_records(self):
        with tempfile.TemporaryDirectory() as temporary:
            parsed = catalog.read_catalog(catalog_file(temporary))
        entry = parsed.matching("KOMB60")[0]
        with self.assertRaisesRegex(ValueError, "record length"):
            catalog.unwrap_entry(entry.payload[:8] + "00" * 10, WRAPPING_KEY)
        first = "00" if entry.payload[10:12] != "00" else "01"
        flipped = entry.payload[:10] + first + entry.payload[12:]
        with self.assertRaisesRegex(ValueError, "RSA-512"):
            catalog.unwrap_entry(flipped, WRAPPING_KEY)


class ImportTests(unittest.TestCase):
    def test_import_writes_owner_only_json_and_keeps_sources(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = catalog_file(root)
            executable = root / "winkfpt.exe"
            executable.write_bytes(b"\x90" * 64)
            output = root / "keys" / "cluster-level3.json"
            with patch.object(catalog, "wrapping_key", return_value=WRAPPING_KEY):
                result = catalog.import_keys(source, executable, output)
            self.assertEqual(result["output"], str(output.resolve()))
            self.assertEqual(source.read_text().count("$K"), 2)
            self.assertEqual(oct(output.stat().st_mode & 0o777), "0o600")
            value = json.loads(output.read_text())
            self.assertEqual(value["format"], "cluster-rsa-private-v1")
            self.assertEqual(set(value["keys"]), {"KOMB60", "KOMBI6"})
            self.assertEqual(int(value["keys"]["KOMB60"]["modulus"], 16), SIMULATION_KEY.public.modulus)
            self.assertEqual(value["provenance"]["decryption"], "3des-ede-ecb")
            self.assertEqual(len(value["provenance"]["records"]), 2)

    def test_import_never_overwrites_an_existing_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = catalog_file(root)
            executable = root / "winkfpt.exe"
            executable.write_bytes(b"\x90" * 64)
            output = root / "key.json"
            output.write_text("protected")
            with patch.object(catalog, "wrapping_key", return_value=WRAPPING_KEY):
                with self.assertRaises(FileExistsError):
                    catalog.import_keys(source, executable, output)
            self.assertEqual(output.read_text(), "protected")

    def test_import_refuses_to_replace_a_source_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = catalog_file(temporary)
            with patch.object(catalog, "wrapping_key", return_value=WRAPPING_KEY):
                with self.assertRaisesRegex(ValueError, "replace a source file"):
                    catalog.import_keys(source, source, source)

    def test_missing_family_is_rejected_before_writing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = catalog_file(root, [record("KOMB60")])
            executable = root / "winkfpt.exe"
            executable.write_bytes(b"\x90" * 64)
            with patch.object(catalog, "wrapping_key", return_value=WRAPPING_KEY):
                with self.assertRaisesRegex(ValueError, "KOMBI6"):
                    catalog.import_keys(source, executable, root / "key.json")
            self.assertFalse((root / "key.json").exists())


if __name__ == "__main__":
    unittest.main()
