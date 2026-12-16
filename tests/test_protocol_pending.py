"""Bounded pending-response handling without ECU or socket access."""

import unittest
from unittest.mock import Mock

from src.jobs import Jobs
from src.transport import FastTelegram, encode_fast
import test_serial_timing


class ProtocolPendingTests(unittest.TestCase):
    connect = test_serial_timing.SerialTimingTests.connect

    @staticmethod
    def reply(payload):
        return encode_fast(FastTelegram(0xF1, 0x60, payload))

    def test_normal_serial_pending_uses_cluster_five_second_wait(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending)
            usb.schedule(3, final)

        connection, usb, clock = self.connect(script)
        connection.timeout = 2
        self.assertEqual(connection.request(b"\x22\x30\x00"), b"\x62\x30\x00\x01")
        self.assertEqual(len(usb.writes), 1)

    def test_three_pending_replies_restart_the_five_second_window(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending)
            usb.schedule(4.9, pending)
            usb.schedule(9.8, pending)
            usb.schedule(14.7, final)

        connection, usb, clock = self.connect(script)
        connection.timeout = 2
        self.assertEqual(connection.request(b"\x22\x30\x00"), b"\x62\x30\x00\x01")
        self.assertEqual(len(usb.writes), 1)

    def test_fourth_pending_reply_exceeds_cluster_limit_without_resend(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending)
            usb.schedule(0.01, pending)
            usb.schedule(0.02, pending)
            usb.schedule(0.03, pending)
            usb.schedule(0.04, final)

        connection, usb, clock = self.connect(script)
        with self.assertRaisesRegex(TimeoutError, "pending"):
            connection.request(b"\x22\x30\x00")
        self.assertEqual(len(usb.writes), 1)

    def test_explicit_overall_pending_budget_is_preserved(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending)
            usb.schedule(0.1, pending)
            usb.schedule(0.2, pending)
            usb.schedule(0.35, final)

        connection, usb, clock = self.connect(script)
        with self.assertRaisesRegex(TimeoutError, "response timed out"):
            connection.request(b"\x22\x30\x00", timeout=0.05, pending_timeout=0.3)
        self.assertAlmostEqual(clock.now, 0.3)
        self.assertEqual(len(usb.writes), 1)

    def test_jobs_forwards_pending_budget_without_overriding_standard_timeout(self):
        connection = Mock()
        connection.request.return_value = b"\x62\x30\x00\x01"
        result = Jobs(connection, lambda _: None).exchange(
            "Read coding block 3000", b"\x22\x30\x00", b"\x62\x30\x00", pending_timeout=5
        )
        self.assertEqual(result, b"\x01")
        self.assertEqual(connection.request.call_args.kwargs.get("pending_timeout"), 5)

    def test_already_decoded_final_response_survives_host_descheduling(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending + final)

        connection, usb, clock = self.connect(script)
        self.assertEqual(
            connection.request(
                b"\x22\x30\x00",
                timeout=0.05,
                pending_timeout=0.1,
                pending=lambda _: clock.sleep(0.2),
            ),
            b"\x62\x30\x00\x01",
        )
        self.assertEqual(len(usb.writes), 1)

    def test_cancellation_after_pending_is_not_hidden_by_queued_final_response(self):
        pending = self.reply(b"\x7f\x22\x78")
        final = self.reply(b"\x62\x30\x00\x01")

        def script(usb, request):
            usb.schedule(0, request + pending + final)

        connection, usb, clock = self.connect(script)
        cancelled = []
        connection.interrupted = lambda: bool(cancelled)
        with self.assertRaisesRegex(RuntimeError, "Stopped"):
            connection.request(b"\x22\x30\x00", pending=lambda _: cancelled.append(True))
        self.assertEqual(len(usb.writes), 1)


if __name__ == "__main__":
    unittest.main()
