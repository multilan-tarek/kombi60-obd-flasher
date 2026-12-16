"""KWP job recipes from the SP-Daten 10FLASH programming SGBD."""

import time
from dataclasses import dataclass

from .profiles import profile_from_reference


@dataclass(frozen=True)
class FlashTimes:
    erase: int
    signature: int
    reset: int
    authentication: int


class EcuError(RuntimeError):
    def __init__(self, name, service, code):
        super().__init__(f"{name}: ECU rejected the request (NRC 0x{code:02X})")
        self.service = service
        self.code = code


class Jobs:
    def __init__(self, connection, log, interrupted=lambda: False):
        self.connection = connection
        self.log = log
        self.interrupted = interrupted

    def exchange(self, name, request, prefix=None, timeout=None, pending_timeout=None):
        if self.interrupted():
            raise RuntimeError("Stopped")
        self.log(name)
        if timeout is None and pending_timeout is None:
            response = self.connection.request(request)
        else:
            response = self.connection.request(request, timeout=timeout, pending_timeout=pending_timeout)
        if response[:2] == bytes((0x7F, request[0])):
            code = response[2] if len(response) > 2 else 0
            raise EcuError(name, request[0], code)
        expected = prefix if prefix is not None else bytes((request[0] + 0x40,))
        if not response.startswith(expected):
            raise RuntimeError(f"{name}: unexpected ECU response {response.hex(' ').upper()}")
        return response[len(expected) :]

    def routine(self, name, request, prefix, timeout=None, first_delay=2):
        deadline = time.monotonic() + (self.connection.timeout if timeout is None else timeout)
        incomplete = False
        delay = first_delay
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"{name}: ECU routine timed out")
            try:
                return self.exchange(
                    name,
                    request,
                    prefix,
                    timeout=min(5, remaining) if incomplete else remaining,
                    pending_timeout=remaining,
                )
            except EcuError as error:
                if error.code not in (0x21, 0x23):
                    raise
                incomplete = True
            except TimeoutError:
                if not incomplete:
                    raise
            wait_until = min(deadline, time.monotonic() + delay)
            while time.monotonic() < wait_until:
                if self.interrupted():
                    raise RuntimeError("Stopped")
                time.sleep(min(0.05, max(0, wait_until - time.monotonic())))
            delay = 1

    def identify(self):
        identification = self.exchange("IDENT", b"\x1a\x80", b"\x5a\x80")
        reference = self.exchange("HARDWARE_REFERENZ_LESEN", b"\x22\x25\x02", b"\x62\x25\x02")
        profile = profile_from_reference(reference)
        self.log(f"{profile.chip} ({reference[:7].decode('ascii')})")
        return profile, identification

    def times(self):
        data = self.exchange("FLASH_ZEITEN_LESEN", b"\x22\x25\x01", b"\x62\x25\x01")
        if len(data) in (3, 4):
            return FlashTimes(data[0], data[1], data[2], data[3] if len(data) == 4 else 0)
        if len(data) in (6, 8):
            values = [int.from_bytes(data[offset : offset + 2], "big") for offset in range(0, len(data), 2)]
            return FlashTimes(*values, *([0] if len(values) == 3 else []))
        raise RuntimeError("FLASH_ZEITEN_LESEN: invalid ECU timing response")

    def block_length(self):
        data = self.exchange("FLASH_BLOCKLAENGE_LESEN", b"\x22\x25\x06", b"\x62\x25\x06")
        if len(data) != 2:
            raise RuntimeError("FLASH_BLOCKLAENGE_LESEN: invalid ECU block length")
        length = min(int.from_bytes(data, "big") - 1, 254)
        if length <= 0:
            raise RuntimeError("FLASH_BLOCKLAENGE_LESEN: ECU permits no transfer data")
        return length

    def programming_status(self):
        data = self.exchange("FLASH_PROGRAMMIER_STATUS_LESEN", b"\x31\x0a", b"\x71\x0a")
        if len(data) != 1:
            raise RuntimeError("FLASH_PROGRAMMIER_STATUS_LESEN: invalid ECU status")
        return data[0]

    def serial_number(self):
        data = self.exchange("SERIENNUMMER_LESEN", b"\x1a\x89", b"\x5a\x89")
        if not data or any(value < 0x20 or value > 0x7E for value in data):
            raise RuntimeError("SERIENNUMMER_LESEN: invalid ECU serial number")
        return data.decode("ascii")

    def request_authentication(self, level, user_id):
        request = bytes((0x31, 0x07, level)) + user_id.to_bytes(4, "big")
        data = self.exchange("AUTHENTISIERUNG_ZUFALLSZAHL_LESEN", request, b"\x71\x07")
        if len(data) != 8:
            raise RuntimeError("AUTHENTISIERUNG_ZUFALLSZAHL_LESEN: invalid ECU challenge length")
        return data

    def authenticate(self, key_data):
        data = self.routine("AUTHENTISIERUNG_START", b"\x31\x08" + key_data, b"\x71\x08")
        if data != b"\x01":
            raise RuntimeError(f"AUTHENTISIERUNG_START: ECU authentication status {data.hex().upper()}")
        return data

    def programming_mode(self):
        return self.exchange("DIAGNOSE_MODE ECUPM", b"\x10\x85", b"\x50\x85")

    @staticmethod
    def memory_request(service, address, length, space=0x06):
        if not 0 <= address <= 0xFFFFFF or not 1 <= length <= 0xFFFFFF:
            raise ValueError("Programming address or length exceeds the job's 24-bit fields")
        location = address.to_bytes(3, "big") + bytes((space,))
        count = length.to_bytes(3, "big")
        if service == 0x31:
            return b"\x31\x02" + location + count
        if service in (0x34, 0x37):
            return bytes((service,)) + location + b"\x00" + count
        raise ValueError("Unsupported programming memory job")

    def erase(self, address, length, timeout=None):
        request = self.memory_request(0x31, address, length)
        data = self.routine("FLASH_LOESCHEN", request, b"\x71\x02", timeout=timeout)
        if data != b"\x01":
            raise RuntimeError(f"FLASH_LOESCHEN: ECU erase status {data.hex().upper()}")

    def download(self, address, length):
        request = self.memory_request(0x34, address, length)
        data = self.exchange("FLASH_SCHREIBEN_ADRESSE", request)
        if len(data) not in (1, 2):
            raise RuntimeError("FLASH_SCHREIBEN_ADRESSE: invalid ECU block length")
        return int.from_bytes(data, "big")

    def transfer(self, data, block_count):
        if not 1 <= len(data) <= 254:
            raise ValueError("FLASH_SCHREIBEN requires 1..254 data bytes")
        response = self.exchange("FLASH_SCHREIBEN_XXL", b"\x36" + data)
        if len(response) != 3 or response[2] != 1:
            raise RuntimeError(f"FLASH_SCHREIBEN: ECU transfer status {response.hex().upper()}")
        if int.from_bytes(response[:2], "big") != block_count & 0xFFFF:
            raise RuntimeError("FLASH_SCHREIBEN: ECU acknowledged a different block count")

    def transfer_end(self, address, length):
        return self.exchange("FLASH_SCHREIBEN_ENDE", self.memory_request(0x37, address, length))

    def signature(self, timeout=None, first_delay=2):
        data = self.routine(
            "FLASH_SIGNATUR_PRUEFEN", b"\x31\x09\x02", b"\x71\x09", timeout=timeout, first_delay=first_delay
        )
        if len(data) != 1:
            raise RuntimeError("FLASH_SIGNATUR_PRUEFEN: invalid ECU signature response")
        if data[0] != 1:
            raise RuntimeError(f"FLASH_SIGNATUR_PRUEFEN: ECU signature status 0x{data[0]:02X}")
        return data

    def end_diagnostics(self):
        return self.exchange("DIAGNOSE_ENDE", b"\x20")

    def reset(self):
        return self.exchange("STEUERGERAETE_RESET", b"\x11\x01", b"\x51")
