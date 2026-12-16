"""BMW-FAST diagnostic socket transport."""

import errno
import os
import select
import socket
import time
from collections import deque
from dataclasses import dataclass

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 6801
MAX_PDU_LENGTH = 255


@dataclass(frozen=True)
class FastTelegram:
    target: int
    source: int
    payload: bytes


def encode_fast(telegram):
    payload = bytes(telegram.payload)
    if not 0 <= telegram.target <= 0xFF or not 0 <= telegram.source <= 0xFF:
        raise ValueError("BMW-FAST addresses must fit one byte")
    if not 1 <= len(payload) <= MAX_PDU_LENGTH:
        raise ValueError("BMW-FAST PDU must contain 1..255 bytes")
    if len(payload) <= 0x3F:
        header = bytes((0x80 | len(payload), telegram.target, telegram.source))
    else:
        header = bytes((0x80, telegram.target, telegram.source, len(payload)))
    packet = header + payload
    return packet + bytes((sum(packet) & 0xFF,))


class FastStream:
    """Keep TCP packet boundaries separate from BMW-FAST telegram boundaries."""

    def __init__(self):
        self.buffer = bytearray()

    def feed(self, data):
        self.buffer.extend(data)
        telegrams = []
        while self.buffer:
            if self.buffer[0] & 0xC0 != 0x80:
                raise ValueError("Expected a physically addressed BMW-FAST header")
            if len(self.buffer) < 3:
                break
            length = self.buffer[0] & 0x3F
            offset = 3
            if length == 0:
                if len(self.buffer) < 4:
                    break
                length = self.buffer[3]
                offset = 4
                if length == 0:
                    raise ValueError("Two-byte BMW-FAST lengths exceed this cluster transport")
            end = offset + length + 1
            if len(self.buffer) < end:
                break
            packet = self.buffer[:end]
            if sum(packet[:-1]) & 0xFF != packet[-1]:
                raise ValueError("BMW-FAST checksum mismatch")
            telegrams.append(FastTelegram(packet[1], packet[2], bytes(packet[offset:-1])))
            del self.buffer[:end]
        return telegrams


class FastDiagnosticConnection:
    """Share BMW-FAST request semantics across the byte transports."""

    def __init__(self, timeout, interrupted):
        self.timeout = timeout
        self.interrupted = interrupted
        self.stream = FastStream()
        self.received = deque()
        self.pending_interval = None
        self.pending_limit = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()

    def request(self, payload, target=0x60, source=0xF1, pending=None, timeout=None, pending_timeout=None):
        payload = bytes(payload)
        if self.interrupted():
            raise RuntimeError("Stopped")
        self.send(encode_fast(FastTelegram(target, source, payload)))
        started = time.monotonic()
        deadline = started + (self.timeout if timeout is None else timeout)
        pending_deadline = started + (self.timeout if pending_timeout is None else pending_timeout)
        pending_count = 0
        while True:
            if self.interrupted():
                raise RuntimeError("Stopped")
            # The transport enforces deadlines after consuming queued data.
            telegram = self.receive(deadline)
            if telegram.target != source or telegram.source != target:
                raise RuntimeError("Unexpected BMW-FAST response address")
            if telegram.payload == bytes((0x7F, payload[0], 0x78)):
                pending_count += 1
                if pending_timeout is None and self.pending_interval is not None:
                    if self.pending_limit is not None and pending_count > self.pending_limit:
                        raise TimeoutError("The ECU exceeded the response-pending limit (NRC 0x78)")
                    deadline = time.monotonic() + self.pending_interval
                else:
                    deadline = max(deadline, pending_deadline)
                if pending is not None:
                    pending(telegram.payload)
                continue
            return telegram.payload


class DiagnosticSocket(FastDiagnosticConnection):
    """A job-independent client; ECU negative responses remain ordinary bytes."""

    def __init__(self, host=DEFAULT_HOST, port=DEFAULT_PORT, timeout=30.0, interrupted=lambda: False):
        super().__init__(timeout, interrupted)
        self.socket = self._connect(host, port)

    def _connect(self, host, port):
        deadline = time.monotonic() + self.timeout
        last_error = None
        for family, kind, protocol, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
            connection = socket.socket(family, kind, protocol)
            try:
                connection.setblocking(False)
                error = connection.connect_ex(address)
                if error not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, errno.EINTR):
                    raise OSError(error, os.strerror(error))
                while error:
                    if self.interrupted():
                        raise RuntimeError("Stopped")
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("The OBD connection timed out")
                    _, writable, _ = select.select([], [connection], [], min(0.1, remaining))
                    if writable:
                        error = connection.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                        if error:
                            raise OSError(error, os.strerror(error))
                connection.settimeout(self.timeout)
                return connection
            except OSError as error:
                last_error = error
                connection.close()
            except BaseException:
                connection.close()
                raise
        raise last_error or OSError("No usable OBD socket address")

    def close(self):
        self.socket.close()

    def send(self, packet):
        self.socket.settimeout(self.timeout)
        self.socket.sendall(packet)

    def receive(self, deadline):
        while not self.received:
            if self.interrupted():
                raise RuntimeError("Stopped")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("The ECU response timed out")
            self.socket.settimeout(min(0.1, remaining))
            try:
                data = self.socket.recv(4096)
            except socket.timeout:
                continue
            if not data:
                raise ConnectionError("OBD connection closed")
            self.received.extend(self.stream.feed(data))
        return self.received.popleft()
