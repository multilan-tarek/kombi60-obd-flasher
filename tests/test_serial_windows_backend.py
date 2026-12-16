"""Exercise installed pySerial Windows code with kernel32 call doubles.

This runs the real backend's Python logic, not the Windows ABI, FTDI driver,
or physical adapter. No serial device is opened.
"""

from contextlib import contextmanager
import ctypes
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import serial

from src import serial_transport, transport
from src.coding import BLOCKS, CodingSession
from src.custom_coding import DEFAULT_RECORD


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, duration):
        self.now += duration


class Kernel32:
    def __init__(self, clock, on_write):
        self.clock = clock
        self.on_write = on_write
        self.calls = []
        self.functions = {}
        self.events = []
        self.rx = bytearray()
        self.completed = {}
        self.handle = 20
        self.port = None
        self.configurations = []
        self.settings = []
        self.writes = []
        self.closed = []
        self.fail_configuration = False
        self.pending_read = False
        self.pending_write = False
        self.last_error = 0
        self.fail_reads = False
        self.partial_write = False

    def __getattr__(self, name):
        if name not in self.functions:

            def call(*args):
                return self.dispatch(name, args)

            self.functions[name] = call
        return self.functions[name]

    @staticmethod
    def deref(value):
        return getattr(value, "_obj", value)

    def schedule(self, delay, data):
        self.events.append((self.clock.now + delay, bytes(data)))
        self.events.sort(key=lambda event: event[0])

    def release(self):
        while self.events and self.events[0][0] <= self.clock.now:
            self.rx.extend(self.events.pop(0)[1])

    def dispatch(self, name, args):
        self.calls.append((self.clock.now, name))
        if name in ("CreateFileW", "CreateFileA"):
            assert args[2] == 0, "Port must be opened exclusively"
            self.port = args[0]
            return 10
        if name in ("CreateEventW", "CreateEventA"):
            self.handle += 1
            return self.handle
        if name == "GetCommState":
            return 1
        if name == "SetCommState":
            dcb = self.deref(args[1])
            self.configurations.append(
                {
                    key: getattr(dcb, key)
                    for key in (
                        "BaudRate",
                        "ByteSize",
                        "Parity",
                        "StopBits",
                        "fBinary",
                        "fParity",
                        "fDtrControl",
                        "fRtsControl",
                        "fOutxCtsFlow",
                        "fOutxDsrFlow",
                        "fOutX",
                        "fInX",
                        "fNull",
                        "fErrorChar",
                        "fAbortOnError",
                    )
                }
            )
            return 0 if self.fail_configuration else 1
        if name == "GetCommTimeouts":
            value = self.deref(args[1])
            value.ReadTotalTimeoutConstant = 77
            value.WriteTotalTimeoutConstant = 78
            return 1
        if name == "SetCommTimeouts":
            timeouts = self.deref(args[1])
            self.settings.append({field[0]: getattr(timeouts, field[0]) for field in timeouts._fields_})
            return 1
        if name == "PurgeComm":
            self.release()
            self.rx.clear()
            return 1
        if name == "ClearCommError":
            if self.fail_reads:
                return 0
            self.release()
            self.deref(args[1]).value = 0
            state = self.deref(args[2])
            state.cbInQue = len(self.rx)
            state.cbOutQue = 0
            return 1
        if name == "WriteFile":
            packet = bytes(args[1][: args[2]])
            self.writes.append(packet)
            transferred = 2 if self.partial_write else len(packet)
            self.deref(args[3]).value = transferred
            self.completed[self.deref(args[4]).hEvent] = transferred
            self.on_write(self, packet)
            self.last_error = 997 if self.pending_write else 0
            return 0 if self.pending_write else 1
        if name == "ReadFile":
            self.release()
            timeout = self.settings[-1]["ReadTotalTimeoutConstant"] / 1000
            if not self.rx and timeout:
                end = self.clock.now + timeout
                self.clock.now = min(end, self.events[0][0]) if self.events else end
                self.release()
            count = min(args[2], len(self.rx))
            data = bytes(self.rx[:count])
            del self.rx[:count]
            ctypes.memmove(args[1], data, count)
            self.deref(args[3]).value = count
            self.completed[self.deref(args[4]).hEvent] = count
            self.last_error = 997 if self.pending_read else 0
            return 0 if self.pending_read else 1
        if name == "GetOverlappedResult":
            self.deref(args[2]).value = self.completed.get(self.deref(args[1]).hEvent, 0)
            self.last_error = 0
            return 1
        if name == "GetLastError":
            return self.last_error
        if name == "CloseHandle":
            self.closed.append(args[0])
            return 1
        if name in ("SetupComm", "SetCommMask", "ResetEvent", "EscapeCommFunction"):
            return 1
        raise AssertionError(f"Unexpected kernel32 API: {name}")


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@contextmanager
def connection_fixture(script, device="COM12", timeout=0.4, interrupted=None, configure=lambda api: None):
    clock = Clock()
    api = Kernel32(clock, script)
    configure(api)
    serial_dir = Path(serial.__file__).parent
    with (
        patch.dict(sys.modules),
        patch.object(ctypes, "WinDLL", lambda name: api, create=True),
        patch.object(ctypes, "WinError", lambda: OSError("Simulated Win32 device failure"), create=True),
    ):
        win32 = load_module("serial.win32", serial_dir / "win32.py")
        with patch.object(serial, "win32", win32, create=True):
            backend = load_module("serial._cluster_test_win32", serial_dir / "serialwin32.py")
            with (
                patch.object(serial_transport.serial, "Serial", backend.Serial),
                patch.object(serial_transport, "time", clock),
                patch.object(transport, "time", clock),
            ):

                def connect():
                    return serial_transport.DiagnosticSerial(
                        device, timeout=timeout, interrupted=interrupted or (lambda: False)
                    )

                yield api, clock, connect


REQUEST = bytes.fromhex("82 60 F1 1A 80 6D")
RESPONSE = bytes.fromhex("82 F1 60 5A 80 AD")


def payload_of(packet):
    return packet[3:-1] if packet[0] & 0x3F else packet[4:-1]


def reply_packet(payload):
    return transport.encode_fast(transport.FastTelegram(0xF1, 0x60, payload))


class SerialWindowsBackendTests(unittest.TestCase):
    def assert_closed(self, api):
        self.assertEqual(sorted(api.closed), [10, 21, 22])
        self.assertEqual(api.settings[-1]["ReadTotalTimeoutConstant"], 77)
        self.assertEqual(api.settings[-1]["WriteTotalTimeoutConstant"], 78)

    def test_open_configures_exclusive_com12_once_with_fixed_uart_and_timeouts(self):
        def script(api, request):
            api.schedule(0, request[:2])
            api.schedule(0.03, request[2:] + RESPONSE[:3])
            api.schedule(0.06, RESPONSE[3:])

        with connection_fixture(script) as (api, clock, connect):
            with connect() as connection:
                for _ in range(10):
                    self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
                self.assertEqual(len(api.configurations), 1)
                self.assertEqual(api.port, r"\\.\COM12")
                self.assertEqual(
                    api.configurations[0],
                    {
                        "BaudRate": 115200,
                        "ByteSize": 8,
                        "Parity": 0,
                        "StopBits": 0,
                        "fBinary": 1,
                        "fParity": 0,
                        "fDtrControl": 1,
                        "fRtsControl": 0,
                        "fOutxCtsFlow": 0,
                        "fOutxDsrFlow": 0,
                        "fOutX": 0,
                        "fInX": 0,
                        "fNull": 0,
                        "fErrorChar": 0,
                        "fAbortOnError": 0,
                    },
                )
                self.assertEqual(api.settings[0]["ReadIntervalTimeout"], 0xFFFFFFFF)
                self.assertEqual(api.settings[0]["ReadTotalTimeoutConstant"], 0)
                self.assertEqual(api.settings[0]["WriteTotalTimeoutConstant"], 100)
            self.assert_closed(api)

    def test_repeated_complete_coding_reads_with_varied_driver_chunks(self):
        for custom in (False, True):
            with self.subTest(custom=custom):
                blocks = {
                    block.did: bytes((block.did + index) & 0xFF for index in range(block.length)) for block in BLOCKS
                }
                if custom:
                    blocks[0x3F00] = DEFAULT_RECORD

                def script(api, request):
                    payload = payload_of(request)
                    if payload == b"\x1a\x9b":
                        response = b"\x5a\x9b\x06"
                    else:
                        self.assertEqual(payload[0], 0x22)
                        did = int.from_bytes(payload[1:], "big")
                        response = b"\x62" + payload[1:] + blocks[did] if did in blocks else b"\x7f\x22\x31"
                    reply = reply_packet(response)
                    mode = len(api.writes) % 4
                    api.pending_read = bool(mode & 1)
                    api.pending_write = bool(mode & 2)
                    if mode == 0:
                        api.schedule(0, request + reply)
                    else:
                        delay = (0, 0.02, 0.08, 0.12)[mode]
                        api.schedule(0, request[:2])
                        api.schedule(delay, request[2:] + reply[:4])
                        api.schedule(delay + 0.04, reply[4:])

                with connection_fixture(script) as (api, clock, connect):
                    with connect() as connection:
                        for _ in range(20):
                            self.assertEqual(CodingSession(connection).read(), blocks)
                        self.assertEqual(len(api.configurations), 1)
                        self.assertEqual(len(api.writes), 20 * (len(BLOCKS) + 2))
                    self.assert_closed(api)

    def test_extended_transfer_pdus_including_maximum_length(self):
        def script(api, request):
            api.pending_read = True
            api.pending_write = True
            self.assertEqual(payload_of(request)[0], 0x36)
            api.schedule(0, request[:3])
            api.schedule(0.03, request[3:] + reply_packet(b"\x76\x00\x01\x01"))

        with connection_fixture(script) as (api, clock, connect):
            with connect() as connection:
                for length in range(1, 256):
                    payload = b"\x36" + bytes(range(length - 1))
                    self.assertEqual(connection.request(payload), b"\x76\x00\x01\x01")
                    self.assertEqual(payload_of(api.writes[-1]), payload)
                self.assertEqual(len(api.configurations), 1)
            self.assert_closed(api)

    def test_pending_continuation_does_not_resend_or_purge_response(self):
        def script(api, request):
            api.pending_read = True
            api.pending_write = True
            api.schedule(0, request + reply_packet(b"\x7f\x1a\x78"))
            api.schedule(3, RESPONSE)

        with connection_fixture(script) as (api, clock, connect):
            with connect() as connection:
                self.assertEqual(connection.request(b"\x1a\x80"), b"\x5a\x80")
                self.assertEqual(api.writes, [REQUEST])
                self.assertEqual(sum(name == "PurgeComm" for _, name in api.calls), 2)
                self.assertEqual(len(api.configurations), 1)
            self.assert_closed(api)

    def test_corrupt_echo_is_rejected_without_resending(self):
        def script(api, request):
            api.schedule(0, request[:2] + b"\xe1" + request[3:] + RESPONSE)

        with connection_fixture(script) as (api, clock, connect):
            with connect() as connection:
                with self.assertRaisesRegex(ConnectionError, "expected 0xF1, received 0xE1"):
                    connection.request(b"\x1a\x80")
                self.assertEqual(api.writes, [REQUEST])
            self.assert_closed(api)

    def test_missing_echo_and_silent_response_are_bounded(self):
        for echo in (False, True):
            with self.subTest(echo=echo):

                def script(api, request):
                    if echo:
                        api.schedule(0, request)

                with connection_fixture(script) as (api, clock, connect):
                    with connect() as connection:
                        with self.assertRaises(TimeoutError):
                            connection.request(b"\x1a\x80")
                        self.assertLess(clock.now, 0.55)
                        self.assertEqual(api.writes, [REQUEST])
                    self.assert_closed(api)

    def test_cancellation_and_removal_release_handles(self):
        for removal in (False, True):
            with self.subTest(removal=removal):

                def script(api, request):
                    if removal:
                        api.fail_reads = True

                with connection_fixture(script) as (api, clock, connect):
                    with connect() as connection:
                        connection.interrupted = lambda: not removal and clock.now >= 0.02
                        with self.assertRaises(OSError if removal else RuntimeError):
                            connection.request(b"\x1a\x80")
                        self.assertEqual(api.writes, [REQUEST])
                    self.assert_closed(api)

    def test_open_failure_and_partial_write_release_handles_without_retries(self):
        def script(api, request):
            api.schedule(0, request + RESPONSE)

        with connection_fixture(script, configure=lambda api: setattr(api, "fail_configuration", True)) as (
            api,
            clock,
            connect,
        ):
            with self.assertRaises(serial.SerialException):
                connect()
            self.assertEqual(api.writes, [])
            self.assert_closed(api)

        with connection_fixture(script, configure=lambda api: setattr(api, "partial_write", True)) as (
            api,
            clock,
            connect,
        ):
            with connect() as connection:
                with self.assertRaises(serial.SerialTimeoutException):
                    connection.request(b"\x1a\x80")
                self.assertEqual(api.writes, [REQUEST])
            self.assert_closed(api)


if __name__ == "__main__":
    unittest.main()
