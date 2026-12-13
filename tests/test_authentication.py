"""Native level-3 RSA authentication; the cluster alone accepts or rejects it."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from src import authentication
from src.authentication import (
    authenticate,
    authentication_digest,
    decode_limbs,
    encode_limbs,
    load_keys,
    signed_payload,
)
from simulation_key import SIMULATION_KEY

UID, SERIAL_TAIL, SEED = b"1234", b"1835", bytes.fromhex("1122334455667788")


def verify_response(public, payload, user_id, serial_tail, seed):
    """Test-side check of the generated signature; acceptance stays with the cluster."""
    if len(payload) != 68 or payload[:4] != b"\0\0\0\x10":
        return False
    digest = authentication_digest(user_id, serial_tail, seed)
    return pow(decode_limbs(payload[4:]), public.exponent, public.modulus) == int.from_bytes(digest, "little")


def key_file(root, **overrides):
    value = {
        "format": "cluster-rsa-private-v1",
        "level": 3,
        "public_exponent": 7,
        "keys": {
            family: {
                "modulus": hex(SIMULATION_KEY.public.modulus),
                "private_exponent": hex(SIMULATION_KEY.private_exponent),
            }
            for family in authentication.FAMILIES
        },
    }
    value.update(overrides)
    path = Path(root) / "key.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


class LimbTests(unittest.TestCase):
    def test_limbs_are_least_significant_32_bit_words_first(self):
        value = 0x112233445566778899AABBCCDDEEFF00
        self.assertEqual(encode_limbs(value, 4), bytes.fromhex("DDEEFF0099AABBCC5566778811223344"))
        self.assertEqual(decode_limbs(encode_limbs(value)), value)
        for item in (0, 1, (1 << 512) - 1):
            self.assertEqual(decode_limbs(encode_limbs(item)), item)

    def test_limb_buffer_bounds_are_enforced(self):
        with self.assertRaisesRegex(ValueError, "does not fit"):
            encode_limbs(1 << 512)
        with self.assertRaisesRegex(ValueError, "complete 32-bit words"):
            decode_limbs(b"\0\0\0")


class PayloadTests(unittest.TestCase):
    def test_signed_payload_is_rsa_512_over_the_md5_digest(self):
        payload = signed_payload(SIMULATION_KEY, UID, SERIAL_TAIL, SEED)
        self.assertEqual(len(payload), 68)
        self.assertEqual(payload[:4], b"\0\0\0\x10")
        digest = authentication_digest(UID, SERIAL_TAIL, SEED)
        self.assertEqual(
            pow(decode_limbs(payload[4:]), 7, SIMULATION_KEY.public.modulus), int.from_bytes(digest, "little")
        )
        self.assertTrue(verify_response(SIMULATION_KEY.public, payload, UID, SERIAL_TAIL, SEED))

    def test_changed_input_or_signature_is_rejected(self):
        payload = signed_payload(SIMULATION_KEY, UID, SERIAL_TAIL, SEED)
        cases = (
            (payload, b"9999", SERIAL_TAIL, SEED),
            (payload, UID, b"xxxx", SEED),
            (payload, UID, SERIAL_TAIL, b"\0" * 8),
        )
        for item, user, tail, seed in cases:
            self.assertFalse(verify_response(SIMULATION_KEY.public, item, user, tail, seed))
        tampered = payload[:-1] + bytes([payload[-1] ^ 1])
        self.assertFalse(verify_response(SIMULATION_KEY.public, tampered, UID, SERIAL_TAIL, SEED))
        self.assertFalse(verify_response(SIMULATION_KEY.public, b"\0\0\0\x10" + b"\0" * 63, UID, SERIAL_TAIL, SEED))

    def test_digest_requires_a_4_byte_user_id_and_8_byte_seed(self):
        for user, tail, seed in ((b"123", SERIAL_TAIL, SEED), (UID, SERIAL_TAIL, SEED[:7]), (UID, b"", SEED)):
            with self.assertRaisesRegex(ValueError, "4-byte user ID"):
                authentication_digest(user, tail, seed)


class KeyFileTests(unittest.TestCase):
    def test_loaded_key_matches_the_simulation_key(self):
        with tempfile.TemporaryDirectory() as temporary:
            keys = load_keys(key_file(temporary))
        self.assertEqual(keys, {"KOMB60": SIMULATION_KEY, "KOMBI6": SIMULATION_KEY})

    def test_missing_key_reports_the_import_command(self):
        with self.assertRaisesRegex(RuntimeError, "src.catalog"):
            load_keys("/nonexistent/cluster-key.json")

    def test_invalid_key_files_are_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            cases = (
                ("format", "dde5-rsa-private-v1"),
                ("level", 2),
                ("public_exponent", 3),
                ("keys", {}),
            )
            for name, value in cases:
                with self.subTest(name=name):
                    with self.assertRaises(ValueError):
                        load_keys(key_file(temporary, **{name: value}))
            path = key_file(temporary)
            value = json.loads(path.read_text())
            value["keys"]["KOMB60"]["private_exponent"] = hex(3)
            path.write_text(json.dumps(value))
            with self.assertRaisesRegex(ValueError, "does not match"):
                load_keys(path)

    def test_environment_selects_the_key_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = key_file(temporary)
            with patch.dict("os.environ", {"CLUSTER_FLASHER_KEY": str(path)}):
                self.assertEqual(authentication.key_path(), path)
                self.assertEqual(load_keys()["KOMB60"], SIMULATION_KEY)


class AuthenticationFlowTests(unittest.TestCase):
    def test_flow_requests_one_seed_and_signs_the_serial_tail(self):
        calls = []
        keys = {family: SIMULATION_KEY for family in authentication.FAMILIES}

        class Jobs:
            @staticmethod
            def serial_number():
                calls.append("serial")
                return "000011835"

            @staticmethod
            def request_authentication(level, user_id):
                calls.append((level, user_id))
                return SEED

            @staticmethod
            def authenticate(response):
                calls.append(("release", response))
                return b"\x01"

            @staticmethod
            def log(message):
                calls.append(message)

        for generation, family in ((1, "KOMB60"), (2, "KOMB60"), (3, "KOMBI6")):
            calls.clear()
            with self.subTest(generation=generation):
                result = authenticate(Jobs(), SimpleNamespace(generation=generation), keys=keys, nonce=b"abcd")
                self.assertEqual(result["family"], family)
                self.assertEqual(result["status"], "authenticated")
                self.assertEqual(calls[0], "serial")
                self.assertIn((3, 0x61626364), calls)
                releases = [call for call in calls if isinstance(call, tuple) and call[0] == "release"]
                self.assertEqual(len(releases), 1)
                release = releases[0][1]
                self.assertEqual(len(release), 68)
                self.assertTrue(verify_response(SIMULATION_KEY.public, release, b"abcd", SERIAL_TAIL, SEED))

    def test_unknown_generation_is_rejected_before_the_ecu_is_contacted(self):
        class Jobs:
            @staticmethod
            def serial_number():
                raise AssertionError("The ECU must not be contacted without a known generation")

        with self.assertRaisesRegex(ValueError, "generation"):
            authenticate(Jobs(), SimpleNamespace(generation=4), keys={"KOMB60": SIMULATION_KEY})

    def test_rejected_authentication_is_not_reported_as_success(self):
        class Jobs:
            @staticmethod
            def serial_number():
                return "000011835"

            @staticmethod
            def request_authentication(level, user_id):
                return SEED

            @staticmethod
            def authenticate(response):
                return b"\x02"

            @staticmethod
            def log(message):
                pass

        with self.assertRaisesRegex(RuntimeError, "did not accept"):
            authenticate(
                Jobs(),
                SimpleNamespace(generation=1),
                keys={family: SIMULATION_KEY for family in authentication.FAMILIES},
                nonce=b"abcd",
            )


if __name__ == "__main__":
    unittest.main()
