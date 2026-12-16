"""NETTODAT files and normal diagnostic coding transfers."""

import os
import re
import tempfile
import time
from dataclasses import dataclass
from functools import reduce
from operator import xor
from pathlib import Path

from .custom_coding import (
    CUSTOM_CODING_DID,
    CUSTOM_CODING_LENGTH,
    DEFAULT_RECORD,
    ENGINE_OFFSET,
    ENGINE_TYPES,
    MAGIC_OFFSET,
    SCHEMA_OFFSET,
    RESERVED_OFFSET,
    TRANSMISSION_OFFSET,
    TRANSMISSION_TYPES,
    custom_coding_record_valid,
)
from .jobs import EcuError, Jobs


@dataclass(frozen=True)
class CodingBlock:
    did: int
    length: int
    checksum: bool = True


BLOCKS = (
    CodingBlock(0x3000, 18),
    CodingBlock(0x3001, 51),
    CodingBlock(0x3002, 9),
    CodingBlock(0x3003, 2),
    CodingBlock(0x3004, 12),
    CodingBlock(0x3005, 19),
    CodingBlock(0x3006, 30),
    CodingBlock(0x3007, 6),
    CodingBlock(0x3008, 20),
    CodingBlock(0x3009, 32),
    CodingBlock(0x300A, 7),
    CodingBlock(0x3106, 45),
    CodingBlock(0x3C03, 5, False),
    CodingBlock(0x3C04, 4, False),
    CodingBlock(0x3C0F, 4),
)
CUSTOM_BLOCK = CodingBlock(CUSTOM_CODING_DID, CUSTOM_CODING_LENGTH)
BLOCK_BY_DID = {block.did: block for block in (*BLOCKS, CUSTOM_BLOCK)}
RECORD_PATTERN = re.compile(r"([BM]) ([0-9A-Fa-f]{8}),([0-9A-Fa-f]{4}),([0-9A-Fa-f,]+)")


@dataclass(frozen=True)
class NettoEntry:
    address: int
    mask: int
    value: int


def parse_nettodat(text):
    entries = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        match = RECORD_PATTERN.fullmatch(line)
        if match is None:
            raise ValueError(f"Invalid NETTODAT record on line {number}")
        kind, address, count, values = match.groups()
        address = int(address, 16)
        count = int(count, 16)
        tokens = values.split(",")
        if not tokens or any(len(token) != 2 for token in tokens):
            raise ValueError(f"C06 requires byte records on line {number}")
        if not 1 <= count <= (16 if kind == "B" else 8) or len(tokens) != count * (1 if kind == "B" else 2):
            raise ValueError(f"Invalid NETTODAT length on line {number}")
        values = [int(token, 16) for token in tokens]
        for offset in range(count):
            mask, value = (0xFF, values[offset]) if kind == "B" else values[offset * 2 : offset * 2 + 2]
            current_address = address + offset
            block = BLOCK_BY_DID.get(current_address >> 8)
            if block is None or (current_address & 0xFF) >= block.length:
                raise ValueError(f"Address {current_address:08X} is outside C06 coding")
            previous = entries.get(current_address)
            if previous is not None:
                if (previous.value ^ value) & previous.mask & mask:
                    raise ValueError(f"Conflicting values at {current_address:08X}")
                value = (previous.value & previous.mask) | (value & mask)
                mask |= previous.mask
            entries[current_address] = NettoEntry(current_address, mask, value & mask)
    if not entries:
        raise ValueError("NETTODAT file is empty")
    return tuple(entries[address] for address in sorted(entries))


def format_nettodat(blocks):
    lines = []
    catalog = (*BLOCKS, CUSTOM_BLOCK) if CUSTOM_CODING_DID in blocks else BLOCKS
    for block in catalog:
        data = bytes(blocks[block.did])
        if len(data) != block.length:
            raise ValueError(f"Invalid length for coding block {block.did:04X}")
        for offset in range(0, len(data), 16):
            part = data[offset : offset + 16]
            values = ",".join(f"{byte:02X}" for byte in part)
            lines.append(f"B {(block.did << 8) | offset:08X},{len(part):04X},{values}")
    return "\r\n".join(lines) + "\r\n"


def merge_block(block, original, entries):
    data = bytearray(original)
    if len(data) != block.length:
        raise ValueError(f"Invalid length for coding block {block.did:04X}")
    entries = tuple(entries)
    for entry in entries:
        if entry.address >> 8 != block.did or not 0 <= (entry.address & 0xFF) < block.length:
            raise ValueError("NETTODAT entry does not belong to this block")
    original_valid = custom_coding_record_valid(data) if block.did == CUSTOM_CODING_DID else False
    erased_export = False
    if block.did == CUSTOM_CODING_DID:
        covered = {entry.address & 0xFF for entry in entries if entry.mask == 0xFF}
        raw = {entry.address & 0xFF: entry.value for entry in entries}
        erased_export = (
            len(entries) == block.length
            and len(covered) == block.length
            and raw[MAGIC_OFFSET] == raw[SCHEMA_OFFSET] == 0xFF
        )
        # A complete raw trace also preserves an unchanged erased or invalid record.
        if len(covered) == block.length and all(
            ((entry.value ^ data[entry.address & 0xFF]) & entry.mask) == 0 for entry in entries
        ):
            return bytes(data)
        if erased_export and all(entry.value == 0xFF for entry in entries):
            return bytes(data)
    if block.did == CUSTOM_CODING_DID and not original_valid:
        data = bytearray(DEFAULT_RECORD)
    selected_offsets = set()
    for entry in entries:
        offset = entry.address & 0xFF
        # A full NCS Dummy export may retain erased, non-selected metadata and
        # ECU fields. Preserve their current/default values; FF flags are valid.
        if (
            erased_export
            and entry.value == 0xFF
            and offset in (MAGIC_OFFSET, SCHEMA_OFFSET, ENGINE_OFFSET, TRANSMISSION_OFFSET, RESERVED_OFFSET)
        ):
            continue
        data[offset] = (data[offset] & (~entry.mask & 0xFF)) | (entry.value & entry.mask)
        if entry.mask:
            selected_offsets.add(offset)
    if block.checksum:
        data[0] = reduce(xor, data[1:], 0)
    if block.did == CUSTOM_CODING_DID:
        if not custom_coding_record_valid(data):
            raise ValueError("Invalid custom coding record")
        for offset, choices, name in (
            (ENGINE_OFFSET, ENGINE_TYPES, "engine ECU"),
            (TRANSMISSION_OFFSET, TRANSMISSION_TYPES, "transmission ECU"),
        ):
            if (
                offset in selected_offsets
                and data[offset] not in choices.values()
                and (not original_valid or data[offset] != original[offset])
            ):
                raise ValueError(f"Unknown {name} value: {data[offset]}")
    return bytes(data)


def save_coding(path, blocks):
    path = Path(path)
    data = format_nettodat(blocks).encode("ascii")
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as output:
            temporary = Path(output.name)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


class CodingSession:
    def __init__(self, connection, log=lambda _: None, progress=lambda *_: None, interrupted=lambda: False):
        self.jobs = Jobs(connection, log, interrupted)
        self.progress = progress
        self.interrupted = interrupted

    def check_interruption(self):
        if self.interrupted():
            raise RuntimeError("Stopped")

    def prepare(self, timeout=None):
        index = self.jobs.exchange(
            "Read coding index", b"\x1a\x9b", b"\x5a\x9b", timeout=timeout, pending_timeout=timeout
        )
        if index != b"\x06":
            raise RuntimeError(f"Unsupported coding index: {index.hex(' ').upper()}")

    def read_block(self, block):
        did = block.did.to_bytes(2, "big")
        data = self.jobs.exchange(f"Read coding block {block.did:04X}", b"\x22" + did, b"\x62" + did)
        if len(data) != block.length:
            raise RuntimeError(
                f"Invalid length for coding block {block.did:04X}: expected {block.length} bytes, received {len(data)}"
            )
        return data

    def read(self):
        self.progress(0, 0)
        self.prepare()
        total = len(BLOCKS) + 1
        self.progress(0, total)
        blocks = {}
        for index, block in enumerate(BLOCKS, 1):
            blocks[block.did] = self.read_block(block)
            self.progress(index, total)
        try:
            blocks[CUSTOM_BLOCK.did] = self.read_block(CUSTOM_BLOCK)
        except EcuError as error:
            if error.service != 0x22 or error.code not in (0x10, 0x31):
                raise
        self.check_interruption()
        self.progress(total, total)
        return blocks

    def wait(self, seconds):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.check_interruption()
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))

    def wait_reload(self, reset_seconds):
        self.wait(reset_seconds + 0.5)
        deadline = time.monotonic() + 15
        while True:
            self.check_interruption()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Coding reload timed out")
            try:
                self.prepare(timeout=min(1, remaining))
                return
            except EcuError as error:
                if error.code not in (0x10, 0x21, 0x22):
                    raise
            except TimeoutError:
                pass
            self.wait(0.1)

    def write(self, entries):
        grouped = {}
        for entry in entries:
            block = BLOCK_BY_DID.get(entry.address >> 8)
            if (
                block is None
                or not 0 <= entry.address & 0xFF < block.length
                or not 0 <= entry.mask <= 0xFF
                or not 0 <= entry.value <= 0xFF
            ):
                raise ValueError("Coding entry is outside the supported catalog")
            grouped.setdefault(block.did, []).append(entry)
        if not grouped:
            raise ValueError("Coding file is empty")
        self.progress(0, 0)
        self.prepare()
        plan = []
        for did in sorted(grouped):
            block = BLOCK_BY_DID[did]
            try:
                original = self.read_block(block)
            except EcuError as error:
                if did == CUSTOM_CODING_DID and error.service == 0x22 and error.code in (0x10, 0x31):
                    raise RuntimeError(
                        f"The cluster does not provide additional coding block 3F00 (NRC 0x{error.code:02X}). "
                        "These parameters require firmware supporting this block. No coding was written."
                    ) from error
                raise
            try:
                updated = merge_block(block, original, grouped[did])
            except ValueError as error:
                raise ValueError(f"Coding block {did:04X}: {error}. No coding was written.") from error
            plan.append((block, original, updated))
        total = len(plan) + 1
        reset_seconds = self.jobs.times().reset if any(updated != original for _, original, updated in plan) else 0
        self.progress(0, total)
        verified = 0
        attempted = False
        try:
            for index, (block, original, updated) in enumerate(plan, 1):
                if updated != original:
                    self.check_interruption()
                    attempted = True
                    did = block.did.to_bytes(2, "big")
                    response = self.jobs.exchange(
                        f"Write coding block {block.did:04X}", b"\x2e" + did + updated, b"\x6e" + did
                    )
                    if response:
                        raise RuntimeError(f"Invalid write response for coding block {block.did:04X}")
                    if self.read_block(block) != updated:
                        raise RuntimeError(f"Coding block {block.did:04X} failed readback")
                    verified += 1
                self.progress(index, total)
            if verified:
                response = self.jobs.reset()
                if response not in (b"", b"\x01"):
                    raise RuntimeError("Invalid coding reset response")
                self.wait_reload(reset_seconds)
                for block, original, updated in plan:
                    if updated != original and self.read_block(block) != updated:
                        raise RuntimeError(f"Coding block {block.did:04X} differs after reload")
        except (OSError, RuntimeError, ValueError) as error:
            if attempted:
                raise RuntimeError(
                    f"Coding write incomplete ({verified} blocks verified); coding may have changed: {error}"
                ) from error
            raise
        self.check_interruption()
        self.progress(total, total)
        return verified
