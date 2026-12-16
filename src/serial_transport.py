"""BMW K+DCAN serial byte transport."""

import time

import serial

from .transport import FastDiagnosticConnection

BAUD_RATE = 115200
RESPONSE_TIMEOUT = 2.0
ECHO_TIMEOUT = 0.5
# USB/driver delivery gaps are not the inter-byte gaps on the vehicle bus.
BYTE_TIMEOUT = 0.15
# KOMB60.prg INITIALISIERUNG: BMW-FAST communication parameter 3 is 20 ms.
REQUEST_GAP = 0.020
IO_INTERVAL = 0.1
POLL_INTERVAL = 0.002
# KOMB60 permits the first NRC 0x78 plus two repeats, each with a 5 s wait.
PENDING_INTERVAL = 5.0
PENDING_LIMIT = 3


class DiagnosticSerial(FastDiagnosticConnection):
    """Exchange complete BMW-FAST packets with an echoing K+DCAN cable."""

    def __init__(self, device, timeout=RESPONSE_TIMEOUT, interrupted=lambda: False):
        super().__init__(timeout, interrupted)
        self.pending_interval = PENDING_INTERVAL
        self.pending_limit = PENDING_LIMIT
        self.next_send = 0.0
        self.last_byte = 0.0
        self.serial = serial.Serial(
            port=None,
            baudrate=BAUD_RATE,
            bytesize=serial.EIGHTBITS,
            parity=serial.PARITY_NONE,
            stopbits=serial.STOPBITS_ONE,
            timeout=0,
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
        # pySerial's Windows timeout setters also call SetCommState. Keep the
        # UART configuration fixed while echo/response bytes are on the wire.
        while True:
            self.check_interruption()
            # Drain queued bytes even after a delayed host wakeup.
            available = self.serial.in_waiting
            if available:
                return self.serial.read(min(count, available))
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return b""
            time.sleep(min(POLL_INTERVAL, remaining))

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
            count = self.serial.write(packet[offset:])
            if not count:
                raise TimeoutError("Serial write timed out")
            offset += count

        # The cable echoes the exact outgoing packet before forwarding ECU data.
        pdu_offset = 3 if packet[0] & 0x3F else 4
        service = packet[pdu_offset]
        context = f"service 0x{service:02X}, {len(packet)} bytes"
        offset = 0
        # Include wire time, while bounding even a peer that trickles echo bytes.
        echo_deadline = time.monotonic() + ECHO_TIMEOUT + len(packet) * 10 / BAUD_RATE
        deadline = echo_deadline
        while offset < len(packet):
            available = self.serial.in_waiting
            data = self.read(min(len(packet) - offset, max(1, available)), deadline)
            if not data:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"Serial adapter echo timed out after {offset}/{len(packet)} bytes ({context})")
                continue
            if data != packet[offset : offset + len(data)]:
                index = next(index for index, value in enumerate(data) if value != packet[offset + index])
                position = offset + index
                raise ConnectionError(
                    f"Serial adapter echo mismatch at byte {position + 1}/{len(packet)} "
                    f"({context}): expected 0x{packet[position]:02X}, received 0x{data[index]:02X}"
                )
            offset += len(data)
            deadline = min(echo_deadline, time.monotonic() + BYTE_TIMEOUT)

    def receive(self, deadline):
        while not self.received:
            self.check_interruption()
            partial_deadline = min(deadline, self.last_byte + BYTE_TIMEOUT) if self.stream.buffer else deadline
            available = self.serial.in_waiting
            if not available and time.monotonic() >= partial_deadline:
                if self.stream.buffer:
                    raise TimeoutError("Incomplete serial BMW-FAST telegram")
                raise TimeoutError("The ECU response timed out")
            count = min(4096, max(1, available))
            data = self.read(count, partial_deadline)
            if not data:
                continue
            self.last_byte = time.monotonic()
            self.received.extend(self.stream.feed(data))
        self.next_send = time.monotonic() + REQUEST_GAP
        return self.received.popleft()
