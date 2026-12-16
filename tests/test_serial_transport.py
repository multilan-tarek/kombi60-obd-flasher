"""Exercise the K+DCAN byte transport through real POSIX pseudo terminals."""

import os
import pty
import select
import threading
import time
import unittest

from src.serial_transport import DiagnosticSerial
from src.transport import FastTelegram, encode_fast

IDENT_REQUEST = bytes.fromhex("82 60 F1 1A 80 6D")
IDENT_RESPONSE = bytes.fromhex("82 F1 60 5A 80 AD")


class SerialPeer:
    def __init__(self, script, interrupted=lambda: False):
        self.master, self.slave = pty.openpty()
        self.device = os.ttyname(self.slave)
        self.stop = threading.Event()
        self.errors = []
        self.script = script
        self.connection = DiagnosticSerial(self.device, timeout=0.4, interrupted=interrupted)
        self.worker = threading.Thread(target=self.run)

    def run(self):
        try:
            self.script(self)
        except BaseException as error:
            self.errors.append(error)

    def read(self, count):
        result = bytearray()
        deadline = time.monotonic() + 2
        while len(result) < count:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.master], [], [], remaining)[0]:
                raise TimeoutError("Test peer did not receive the expected request")
            data = os.read(self.master, count - len(result))
            if not data:
                raise EOFError("Test serial peer closed")
            result.extend(data)
        return bytes(result)

    def exchange(self, expected, response):
        actual = self.read(len(expected))
        if actual != expected:
            raise AssertionError(f"Unexpected wire request {actual.hex()}")
        os.write(self.master, actual + response)

    def __enter__(self):
        self.worker.start()
        return self

    def __exit__(self, *args):
        self.stop.set()
        self.worker.join(3)
        self.connection.close()
        os.close(self.slave)
        if self.master is not None:
            os.close(self.master)
        if self.worker.is_alive():
            raise AssertionError("Test serial peer did not stop")
        if self.errors and args[0] is None:
            raise self.errors[0]


class SerialTransportTests(unittest.TestCase):
    def test_exact_echo_and_extended_raw_transfer(self):
        transfer = bytes.fromhex("80 60 F1 C1 36") + bytes(range(192)) + b"\x68"
        accepted = bytes.fromhex("84 F1 60 76 00 01 01 4D")

        def script(peer):
            peer.exchange(IDENT_REQUEST, IDENT_RESPONSE)
            peer.exchange(transfer, accepted)

        with SerialPeer(script) as peer:
            connection = peer.connection
            self.assertEqual(connection.serial.baudrate, 115200)
            self.assertEqual(
                (connection.serial.bytesize, connection.serial.parity, connection.serial.stopbits), (8, "N", 1)
            )
            self.assertEqual((connection.serial.dtr, connection.serial.rts), (True, False))
            self.assertFalse(connection.serial.xonxoff or connection.serial.rtscts or connection.serial.dsrdtr)
            self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
            self.assertEqual(connection.request(b"\x36" + bytes(range(192))), bytes.fromhex("76 00 01 01"))

    def test_echo_first_byte_and_fragment_tail_have_separate_deadlines(self):
        def script(peer):
            actual = peer.read(len(IDENT_REQUEST))
            self.assertEqual(actual, IDENT_REQUEST)
            time.sleep(0.07)
            for byte in actual:
                os.write(peer.master, bytes((byte,)))
                time.sleep(0.015)
            for byte in IDENT_RESPONSE:
                os.write(peer.master, bytes((byte,)))
                time.sleep(0.002)

        with SerialPeer(script) as peer:
            self.assertEqual(peer.connection.request(b"\x1a\x80"), b"\x5a\x80")

    def test_stale_input_is_purged_before_a_new_request(self):
        with SerialPeer(lambda peer: peer.exchange(IDENT_REQUEST, IDENT_RESPONSE)) as peer:
            os.write(peer.master, b"stale")
            deadline = time.monotonic() + 1
            while peer.connection.serial.in_waiting == 0 and time.monotonic() < deadline:
                time.sleep(0.001)
            self.assertEqual(peer.connection.request(b"\x1a\x80"), b"\x5a\x80")

    def test_consecutive_coding_reads_with_delayed_usb_chunks(self):
        blocks = [(0x3000, 18), (0x3001, 51), (0x3002, 9)] * 3

        def script(peer):
            previous_response = None
            for index, (did, size) in enumerate(blocks):
                identifier = did.to_bytes(2, "big")
                request = encode_fast(FastTelegram(0x60, 0xF1, b"\x22" + identifier))
                response = encode_fast(FastTelegram(0xF1, 0x60, b"\x62" + identifier + bytes(range(size))))
                self.assertEqual(peer.read(len(request)), request)
                if previous_response is not None:
                    self.assertGreaterEqual(time.monotonic() - previous_response, 0.020)
                os.write(peer.master, request[:2])
                time.sleep((0.04, 0.08, 0.1)[index % 3])
                os.write(peer.master, request[2:] + response[:4])
                time.sleep(0.08)
                previous_response = time.monotonic()
                os.write(peer.master, response[4:])

        with SerialPeer(script) as peer:
            for did, size in blocks:
                identifier = did.to_bytes(2, "big")
                self.assertEqual(
                    peer.connection.request(b"\x22" + identifier), b"\x62" + identifier + bytes(range(size))
                )

    def test_missing_echo_fails_before_accepting_an_ecu_response(self):
        def script(peer):
            peer.read(len(IDENT_REQUEST))
            peer.stop.wait(1)

        with SerialPeer(script) as peer:
            with self.assertRaisesRegex(TimeoutError, "echo timed out"):
                peer.connection.request(b"\x1a\x80")

    def test_wrong_echo_is_rejected(self):
        def script(peer):
            peer.read(len(IDENT_REQUEST))
            os.write(peer.master, IDENT_RESPONSE)

        with SerialPeer(script) as peer:
            with self.assertRaisesRegex(ConnectionError, "echo mismatch"):
                peer.connection.request(b"\x1a\x80")

    def test_pending_continuation_keeps_input_and_extends_response_wait(self):
        pending = bytes.fromhex("83 F1 60 7F 1A 78 E5")

        def script(peer):
            peer.exchange(IDENT_REQUEST, pending)
            time.sleep(0.08)
            os.write(peer.master, IDENT_RESPONSE)

        notices = []
        with SerialPeer(script) as peer:
            self.assertEqual(
                peer.connection.request(b"\x1a\x80", timeout=0.04, pending_timeout=0.3, pending=notices.append),
                b"\x5a\x80",
            )
        self.assertEqual(notices, [bytes.fromhex("7F 1A 78")])

    def test_corrupt_response_is_rejected(self):
        with SerialPeer(lambda peer: peer.exchange(IDENT_REQUEST, IDENT_RESPONSE[:-1] + b"\xac")) as peer:
            with self.assertRaisesRegex(ValueError, "checksum"):
                peer.connection.request(b"\x1a\x80")

    def test_wrong_response_address_is_rejected(self):
        with SerialPeer(lambda peer: peer.exchange(IDENT_REQUEST, bytes.fromhex("82 F2 60 5A 80 AE"))) as peer:
            with self.assertRaisesRegex(RuntimeError, "response address"):
                peer.connection.request(b"\x1a\x80")

    def test_incomplete_response_uses_the_byte_gap_deadline(self):
        def script(peer):
            peer.exchange(IDENT_REQUEST, IDENT_RESPONSE[:2])
            peer.stop.wait(1)

        with SerialPeer(script) as peer:
            started = time.monotonic()
            with self.assertRaisesRegex(TimeoutError, "Incomplete serial"):
                peer.connection.request(b"\x1a\x80")
            self.assertLess(time.monotonic() - started, 0.3)

    def test_cancellation_during_echo_and_response_is_bounded(self):
        for echo in (False, True):
            with self.subTest(echo=echo):
                interrupted = threading.Event()

                def script(peer):
                    packet = peer.read(len(IDENT_REQUEST))
                    if echo:
                        os.write(peer.master, packet)
                    time.sleep(0.02)
                    interrupted.set()
                    peer.stop.wait(1)

                with SerialPeer(script, interrupted=interrupted.is_set) as peer:
                    started = time.monotonic()
                    with self.assertRaisesRegex(RuntimeError, "Stopped"):
                        peer.connection.request(b"\x1a\x80")
                    self.assertLess(time.monotonic() - started, 0.4)

    def test_device_removal_is_an_io_failure(self):
        def script(peer):
            packet = peer.read(len(IDENT_REQUEST))
            os.write(peer.master, packet)
            time.sleep(0.02)
            os.close(peer.master)
            peer.master = None

        with SerialPeer(script) as peer:
            with self.assertRaises(OSError):
                peer.connection.request(b"\x1a\x80")

    def test_exclusive_port_ownership_is_released_on_close(self):
        with SerialPeer(lambda peer: peer.stop.wait(1)) as peer:
            with self.assertRaises(OSError):
                DiagnosticSerial(peer.device)
            peer.connection.close()
            with DiagnosticSerial(peer.device) as replacement:
                self.assertTrue(replacement.serial.is_open)


if __name__ == "__main__":
    unittest.main()
