"""Program a raw cluster BIN through the SP-Daten diagnostic jobs."""

import time

from .jobs import EcuError, Jobs


class FlashSession:
    def __init__(self, connection, log, progress, interrupted=lambda: False, authenticate=None):
        self.connection = connection
        self.log = log
        self.progress = progress
        self.interrupted = interrupted
        self.authenticate = authenticate
        self.jobs = Jobs(connection, log, interrupted)

    def check_interruption(self):
        if self.interrupted():
            raise RuntimeError("Stopped")

    def wait_reset(self, seconds):
        deadline = time.monotonic() + seconds + 0.5
        while time.monotonic() < deadline:
            self.check_interruption()
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))

    def enter_programming(self, profile, reset_seconds):
        self.check_interruption()
        try:
            self.jobs.programming_mode()
        except EcuError:
            self.check_interruption()
            authenticate = self.authenticate
            if authenticate is None:
                from .authentication import authenticate
            authenticate(self.jobs, profile)
            self.jobs.programming_mode()
        self.wait_reset(reset_seconds)

    @staticmethod
    def bank_ranges(segments):
        for address, data in segments:
            offset = 0
            while offset < len(data):
                current = address + offset
                length = min(len(data) - offset, 0x10000 - (current & 0xFFFF))
                yield current, data[offset : offset + length]
                offset += length

    def program(self, data):
        self.progress(0, 0)
        self.check_interruption()
        profile, _ = self.jobs.identify()
        segments = profile.segments(data)
        total = sum(len(payload) for _, payload in segments)
        times = self.jobs.times()
        self.jobs.programming_status()
        block_length = self.jobs.block_length()
        self.connection.timeout = max(self.connection.timeout, times.erase + 5, times.signature + 5)
        self.enter_programming(profile, times.reset)

        self.check_interruption()
        self.jobs.erase(segments[0][0], total, timeout=times.erase + 1)
        written = 0
        self.progress(written, total)
        for address, payload in self.bank_ranges(segments):
            self.check_interruption()
            available = self.jobs.download(address, len(payload))
            # The resident flash driver programs complete 16-bit words.
            length = min(block_length, available) & ~1
            if length <= 0:
                raise RuntimeError("FLASH_SCHREIBEN_ADRESSE: ECU permits no transfer data")
            block_count = 0
            for offset in range(0, len(payload), length):
                self.check_interruption()
                chunk = payload[offset : offset + length]
                block_count += 1
                self.jobs.transfer(chunk, block_count)
                written += len(chunk)
                self.progress(written, total)
            self.jobs.transfer_end(address, len(payload))

        self.progress(0, 0)
        self.check_interruption()
        self.jobs.programming_status()
        self.jobs.signature(timeout=times.signature + 1, first_delay=1 if profile.generation == 3 else 2)
        # Both supplied PABDs permit 0x0C before reset when ProgrammUndDaten is false.
        status = self.jobs.programming_status()
        if status not in (0x01, 0x0C):
            raise RuntimeError(f"The cluster reported programming status 0x{status:02X} after signature verification")
        self.jobs.end_diagnostics()
        self.jobs.reset()
        self.wait_reset(times.reset)
        status = self.jobs.programming_status()
        if status != 0x01:
            raise RuntimeError(f"The cluster reported programming status 0x{status:02X} after reset")
        self.progress(total, total)
