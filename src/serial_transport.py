"""BMW K+DCAN serial byte transport."""

import time

import serial

from .transport import FastDiagnosticConnection

BAUD_RATE = 115200
RESPONSE_TIMEOUT = 1.2
ECHO_TIMEOUT = 0.12
BYTE_TIMEOUT = 0.03
REQUEST_GAP = 0.003
IO_INTERVAL = 0.1


class DiagnosticSerial(FastDiagnosticConnection):
    """Exchange complete BMW-FAST packets with an echoing K+DCAN cable."""

    def __init__(self, device, timeout=RESPONSE_TIMEOUT, interrupted=lambda: False):
        super().__init__(timeout, interrupted)
        self.next_send = 0.0
        self.last_byte = 0.0
        self.serial = serial.Serial(
            port=None,
            baudrate=BAUD_RATE,
            bytesize=serial.EIGHTBITS,
            parity=serial.PARITY_NONE,
            stopbits=serial.STOPBITS_ONE,
            timeout=IO_INTERVAL,
            write_timeout=IO_INTERVAL,
            xonxoff=False,
            rtscts=False,
            dsrdtr=False,
            exclusive=True,
        )
        # Standard FTDI K+DCAN exposes local TX echo on this line configuration.
        self.serial.dtr = True
        self.serial.rts = False
        self.serial.port = device
        try:
            self.check_interruption()
            self.serial.open()
            self.check_interruption()
        except BaseException:
            self.serial.close()
            raise

    def check_interruption(self):
        if self.interrupted():
            raise RuntimeError("Stopped")

    def close(self):
        self.serial.close()

    def read(self, count, deadline):
        self.check_interruption()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return b""
        self.serial.timeout = min(IO_INTERVAL, remaining)
        return self.serial.read(count)

    def send(self, packet):
        while time.monotonic() < self.next_send:
            self.check_interruption()
            time.sleep(min(REQUEST_GAP, max(0, self.next_send - time.monotonic())))
        self.check_interruption()
        # A new exchange discards old bytes. NRC78 continuation never enters send().
        self.serial.reset_input_buffer()
        self.stream.buffer.clear()
        self.received.clear()
        self.last_byte = 0.0
        deadline = time.monotonic() + self.timeout
        offset = 0
        while offset < len(packet):
            self.check_interruption()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Serial write timed out")
            self.serial.write_timeout = min(IO_INTERVAL, remaining)
            count = self.serial.write(packet[offset:])
            if not count:
                raise TimeoutError("Serial write timed out")
            offset += count

        # The cable echoes the exact outgoing packet before forwarding ECU data.
        offset = 0
        deadline = time.monotonic() + ECHO_TIMEOUT
        while offset < len(packet):
            available = self.serial.in_waiting
            data = self.read(min(len(packet) - offset, max(1, available)), deadline)
            if not data:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Serial adapter echo timed out")
                continue
            if data != packet[offset : offset + len(data)]:
                raise ConnectionError("Serial adapter echo mismatch")
            offset += len(data)
            deadline = time.monotonic() + BYTE_TIMEOUT

    def receive(self, deadline):
        while not self.received:
            self.check_interruption()
            partial_deadline = min(deadline, self.last_byte + BYTE_TIMEOUT) if self.stream.buffer else deadline
            if time.monotonic() >= partial_deadline:
                if self.stream.buffer:
                    raise TimeoutError("Incomplete serial BMW-FAST telegram")
                raise TimeoutError("The ECU response timed out")
            count = min(4096, max(1, self.serial.in_waiting))
            data = self.read(count, partial_deadline)
            if not data:
                continue
            self.last_byte = time.monotonic()
            self.received.extend(self.stream.feed(data))
        self.next_send = time.monotonic() + REQUEST_GAP
        return self.received.popleft()
