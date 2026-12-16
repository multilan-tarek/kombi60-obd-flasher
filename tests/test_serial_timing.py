"""Deterministic USB chunk and host-scheduling regressions without a serial device."""

import unittest
from unittest.mock import patch

from src.serial_transport import DiagnosticSerial
from src.transport import FastTelegram, encode_fast

REQUEST = bytes.fromhex("82 60 F1 1A 80 6D")
RESPONSE = bytes.fromhex("82 F1 60 5A 80 AD")


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class UsbSerial:
    def __init__(self, clock, on_write):
        self.clock = clock
        self.on_write = on_write
        self.events = []
        self.buffer = bytearray()
        self.writes = []
        self.timeout = 0
        self.stall = 0
        self.after_read = lambda data: None

    def schedule(self, delay, data):
        self.events.append((self.clock.now + delay, bytes(data)))
        self.events.sort(key=lambda event: event[0])

    def open(self):
        self.is_open = True

    def close(self):
        self.is_open = False

    @property
    def in_waiting(self):
        self.clock.now += self.stall
        self.stall = 0
        while self.events and self.events[0][0] <= self.clock.now:
            self.buffer.extend(self.events.pop(0)[1])
        return len(self.buffer)

    def reset_input_buffer(self):
        self.in_waiting
        self.buffer.clear()

    def write(self, data):
        self.writes.append(bytes(data))
        self.on_write(self, bytes(data))
        return len(data)

    def read(self, count):
        if not self.in_waiting:
            end = self.clock.now + self.timeout
            self.clock.now = min(end, self.events[0][0]) if self.events else end
            self.in_waiting
        data = bytes(self.buffer[:count])
        del self.buffer[:count]
        self.after_read(data)
        return data


class SerialTimingTests(unittest.TestCase):
    def connect(self, script):
        clock = Clock()
        usb = UsbSerial(clock, script)
        for name, value in (
            ("src.serial_transport.time", clock),
            ("src.transport.time", clock),
            ("src.serial_transport.serial.Serial", lambda **kwargs: usb),
        ):
            replacement = patch(name, value)
            replacement.start()
            self.addCleanup(replacement.stop)
        connection = DiagnosticSerial("timing-fixture", timeout=0.4)
        self.addCleanup(connection.close)
        return connection, usb, clock

    def test_fragmented_echo_and_response_tolerate_usb_delivery_gaps(self):
        def script(usb, request):
            usb.schedule(0, request[:2])
            usb.schedule(0.08, request[2:] + RESPONSE[:3])
            usb.schedule(0.16, RESPONSE[3:])

        connection, usb, _ = self.connect(script)
        self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
        self.assertEqual(usb.writes, [REQUEST])

    def test_queued_echo_is_not_lost_after_host_descheduling(self):
        def script(usb, request):
            usb.schedule(0, request[:3])
            usb.schedule(0.02, request[3:] + RESPONSE)
            usb.after_read = lambda data: setattr(usb, "stall", 0.25) if data == request[:3] else None

        connection, usb, _ = self.connect(script)
        self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
        self.assertEqual(len(usb.writes), 1)

    def test_queued_response_tail_is_not_lost_after_host_descheduling(self):
        def script(usb, request):
            usb.schedule(0, request + RESPONSE[:3])
            usb.schedule(0.02, RESPONSE[3:])
            usb.after_read = lambda data: setattr(usb, "stall", 0.25) if data == RESPONSE[:3] else None

        connection, usb, _ = self.connect(script)
        self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
        self.assertEqual(len(usb.writes), 1)

    def test_wrong_echo_reports_byte_and_service_without_resending(self):
        def script(usb, request):
            usb.schedule(0, request[:4] + b"\x81" + request[5:] + RESPONSE)

        connection, usb, _ = self.connect(script)
        with self.assertRaisesRegex(ConnectionError, r"byte 5/6 .*service 0x1A.*expected 0x80, received 0x81"):
            connection.request(b"\x1a\x80")
        self.assertEqual(usb.writes, [REQUEST])

    def test_partial_echo_timeout_reports_progress_and_remains_bounded(self):
        def script(usb, request):
            usb.schedule(0.45, request[:1])
            usb.schedule(0.7, request[1:] + RESPONSE)

        connection, usb, clock = self.connect(script)
        with self.assertRaisesRegex(TimeoutError, r"echo timed out after 1/6 bytes"):
            connection.request(b"\x1a\x80")
        self.assertLess(clock.now, 0.55)
        self.assertEqual(len(usb.writes), 1)

    def test_repeated_coding_reads_keep_echo_and_response_boundaries(self):
        sequence = [0x3000, 0x3001, 0x3002] * 30
        lengths = {0x3000: 18, 0x3001: 51, 0x3002: 9}
        response_finished = []

        def script(usb, request):
            index = len(usb.writes) - 1
            if response_finished:
                # KOMB60.prg requires 20 ms after the preceding ECU response.
                self.assertGreaterEqual(usb.clock.now - response_finished[-1] + 1e-9, 0.020)
            did = sequence[index]
            self.assertEqual(request, encode_fast(FastTelegram(0x60, 0xF1, b"\x22" + did.to_bytes(2, "big"))))
            payload = b"\x62" + did.to_bytes(2, "big") + bytes(range(lengths[did]))
            reply = encode_fast(FastTelegram(0xF1, 0x60, payload))
            delay = (0, 0.04, 0.08, 0.12)[index % 4]
            usb.schedule(0, request[:2])
            usb.schedule(delay, request[2:] + reply[:4])
            usb.schedule(delay + 0.08, reply[4:])
            response_finished.append(usb.clock.now + delay + 0.08)

        connection, usb, _ = self.connect(script)
        for did in sequence:
            response = connection.request(b"\x22" + did.to_bytes(2, "big"))
            self.assertEqual(response, b"\x62" + did.to_bytes(2, "big") + bytes(range(lengths[did])))
        self.assertEqual(len(usb.writes), len(sequence))

    def test_next_request_waits_after_final_pending_response(self):
        finished = []

        def script(usb, request):
            if len(usb.writes) == 1:
                pending = encode_fast(FastTelegram(0xF1, 0x60, b"\x7f\x1a\x78"))
                usb.schedule(0, request + pending)
                usb.schedule(0.08, RESPONSE)
                finished.append(usb.clock.now + 0.08)
            else:
                self.assertGreaterEqual(usb.clock.now - finished[0] + 1e-9, 0.020)
                usb.schedule(0, request + RESPONSE)

        connection, usb, _ = self.connect(script)
        self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
        self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
        self.assertEqual(usb.writes, [REQUEST, REQUEST])


if __name__ == "__main__":
    unittest.main()
