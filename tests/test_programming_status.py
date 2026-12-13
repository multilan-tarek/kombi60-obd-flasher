"""Stock PABD permits a pending program state before reset, never after it."""

import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.jobs import FlashTimes
from src.programming import FlashSession
from test_jobs import Connection


class ProgrammingStatusTests(unittest.TestCase):
    @staticmethod
    def connection(pre_reset, final):
        return Connection(
            [
                bytes.fromhex("710A01"),
                bytes.fromhex("710201"),
                bytes.fromhex("740002"),
                bytes.fromhex("76000101"),
                bytes.fromhex("77"),
                bytes.fromhex("710A0C"),
                bytes.fromhex("710901"),
                bytes((0x71, 0x0A, pre_reset)),
                b"\x60",
                b"\x51",
                bytes((0x71, 0x0A, final)),
            ]
        )

    @staticmethod
    def program(connection, generation):
        progress = []
        session = FlashSession(connection, lambda _: None, lambda *value: progress.append(value))
        profile = SimpleNamespace(generation=generation, segments=lambda data: [(0xF90000, data)])
        with (
            patch.object(session.jobs, "identify", return_value=(profile, b"")),
            patch.object(session.jobs, "times", return_value=FlashTimes(1, 1, 0, 0)),
            patch.object(session.jobs, "block_length", return_value=2),
            patch.object(session, "enter_programming"),
            patch.object(session, "wait_reset"),
        ):
            session.program(b"\x12\x34")
        return progress

    def test_stock_pre_reset_states_succeed_only_after_final_normal_status(self):
        for generation in (1, 2, 3):
            for status in (0x01, 0x0C):
                with self.subTest(generation=generation, status=status):
                    connection = self.connection(status, 0x01)
                    progress = self.program(connection, generation)
                    self.assertEqual(connection.requests[-3:], [b"\x20", bytes.fromhex("1101"), bytes.fromhex("310A")])
                    self.assertEqual(progress[-1], (2, 2))
                    self.assertFalse(connection.replies)

    def test_other_pre_reset_states_report_the_value_and_do_not_reset(self):
        for status in (0x00, 0x05, 0x06, 0xFF):
            with self.subTest(status=status):
                connection = self.connection(status, 0x01)
                with self.assertRaisesRegex(RuntimeError, f"status 0x{status:02X} after signature verification"):
                    self.program(connection, 1)
                self.assertNotIn(bytes.fromhex("1101"), connection.requests)
                self.assertEqual(len(connection.replies), 3)

    def test_rejected_diagnostic_end_aborts_before_reset(self):
        connection = self.connection(0x0C, 0x01)
        connection.replies[8] = bytes.fromhex("7F2022")
        with self.assertRaisesRegex(RuntimeError, "NRC 0x22"):
            self.program(connection, 1)
        self.assertEqual(connection.requests[-1], b"\x20")
        self.assertNotIn(bytes.fromhex("1101"), connection.requests)
        self.assertEqual(list(connection.replies), [b"\x51", bytes.fromhex("710A01")])

    def test_pending_state_after_reset_is_still_an_error(self):
        for generation in (1, 2, 3):
            with self.subTest(generation=generation):
                connection = self.connection(0x0C, 0x0C)
                with self.assertRaisesRegex(RuntimeError, "status 0x0C after reset"):
                    self.program(connection, generation)
                self.assertEqual(connection.requests[-3:], [b"\x20", bytes.fromhex("1101"), bytes.fromhex("310A")])
                self.assertFalse(connection.replies)


if __name__ == "__main__":
    unittest.main()
