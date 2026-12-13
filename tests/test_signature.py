"""A positive diagnostic service is not proof of a successful signature check."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.jobs import FlashTimes, Jobs
from src.programming import FlashSession
from test_jobs import Connection


class SignatureTests(unittest.TestCase):
    def test_signature_requires_the_original_success_result(self):
        jobs = Jobs(Connection([bytes.fromhex("710901")]), lambda _: None)
        self.assertEqual(jobs.signature(), b"\x01")
        for status in (0x00, 0x02):
            with self.subTest(status=status):
                jobs = Jobs(Connection([bytes((0x71, 0x09, status))]), lambda _: None)
                with self.assertRaisesRegex(RuntimeError, f"ECU signature status 0x{status:02X}"):
                    jobs.signature()
        for response in (b"\x71\x09", b"\x71\x09\x01\x01"):
            with self.subTest(response=response):
                jobs = Jobs(Connection([response]), lambda _: None)
                with self.assertRaisesRegex(RuntimeError, "invalid ECU signature response"):
                    jobs.signature()

    def test_failed_signature_aborts_before_reset_despite_later_normal_status(self):
        connection = Connection(
            [
                bytes.fromhex("710A01"),
                bytes.fromhex("710201"),
                bytes.fromhex("740002"),
                bytes.fromhex("76000101"),
                bytes.fromhex("77"),
                bytes.fromhex("710A05"),
                bytes.fromhex("710902"),
                bytes.fromhex("710A01"),
                bytes.fromhex("5101"),
            ]
        )
        session = FlashSession(connection, lambda _: None, lambda *_: None)
        profile = SimpleNamespace(generation=1, segments=lambda data: [(0xF90000, data)])
        with (
            patch.object(session.jobs, "identify", return_value=(profile, b"")),
            patch.object(session.jobs, "times", return_value=FlashTimes(1, 1, 0, 0)),
            patch.object(session.jobs, "block_length", return_value=2),
            patch.object(session, "enter_programming"),
        ):
            with self.assertRaisesRegex(RuntimeError, "ECU signature status 0x02"):
                session.program(b"\x12\x34")
        self.assertEqual(connection.requests[-1], bytes.fromhex("310902"))
        self.assertNotIn(bytes.fromhex("1101"), connection.requests)
        self.assertEqual(list(connection.replies), [bytes.fromhex("710A01"), bytes.fromhex("5101")])


if __name__ == "__main__":
    unittest.main()
