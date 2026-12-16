"""Shared layout and masked updates for generated Gen2 coding values."""

from dataclasses import dataclass
from functools import reduce
from operator import xor

CUSTOM_CODING_DID = 0x3F00
CUSTOM_CODING_LENGTH = 7
CUSTOM_CODING_RAM = 0x2F80
CUSTOM_CODING_MAGIC = 0x43
CUSTOM_CODING_SCHEMA = 0x01

CHECKSUM_OFFSET = 0
MAGIC_OFFSET = 1
SCHEMA_OFFSET = 2
ENGINE_OFFSET = 3
TRANSMISSION_OFFSET = 4
FLAGS_OFFSET = 5
RESERVED_OFFSET = 6

ENGINE_NONE = 0
ENGINE_DDE509 = 1  # C0/D0 retain the established wire value.
ENGINE_DDE509_E0 = 2
TRANSMISSION_NONE = 0
TRANSMISSION_GKE194 = 1
ENGINE_TYPES = {"none": ENGINE_NONE, "dde509": ENGINE_DDE509, "dde509_e0": ENGINE_DDE509_E0}
TRANSMISSION_TYPES = {"none": TRANSMISSION_NONE, "gke194": TRANSMISSION_GKE194}

FLAG_GEAR_FRAME = 0x01
FLAG_COOLANT = 0x02
FLAG_TRANSMISSION_OIL = 0x04
FLAG_BATTERY_VOLTAGE = 0x08
FLAG_BOOST_PRESSURE = 0x10
FLAG_FUEL_CONTENT = 0x20
FLAG_CONVERTER_SLIP = 0x40
FLAG_UPPER_BC = 0x80
CUSTOM_CODING_FLAGS = (
    FLAG_GEAR_FRAME
    | FLAG_COOLANT
    | FLAG_TRANSMISSION_OIL
    | FLAG_BATTERY_VOLTAGE
    | FLAG_BOOST_PRESSURE
    | FLAG_FUEL_CONTENT
    | FLAG_CONVERTER_SLIP
    | FLAG_UPPER_BC
)
DEFAULT_RECORD = bytes.fromhex("45 43 01 00 00 07 00")
CUSTOM_CODING_DEFAULT = DEFAULT_RECORD


@dataclass(frozen=True)
class CustomCoding:
    engine: int = ENGINE_NONE
    transmission: int = TRANSMISSION_NONE
    flags: int = DEFAULT_RECORD[FLAGS_OFFSET]
    reserved: int = 0


def _enum_value(value, choices, name):
    if isinstance(value, str):
        if value not in choices:
            raise ValueError(f"Unknown {name}: {value}")
        return choices[value]
    if type(value) is not int or value not in choices.values():
        raise ValueError(f"Unknown {name} value: {value}")
    return value


def encode_custom_coding(values=CustomCoding()):
    engine = _enum_value(values.engine, ENGINE_TYPES, "engine ECU")
    transmission = _enum_value(values.transmission, TRANSMISSION_TYPES, "transmission ECU")
    if any(type(value) is not int or not 0 <= value <= 0xFF for value in (values.flags, values.reserved)):
        raise ValueError("Custom coding flags and reserved data must be bytes")
    result = bytearray(
        [0, CUSTOM_CODING_MAGIC, CUSTOM_CODING_SCHEMA, engine, transmission, values.flags, values.reserved]
    )
    result[CHECKSUM_OFFSET] = reduce(xor, result[1:], 0)
    return bytes(result)


def custom_coding_record_valid(data):
    return (
        len(data) == CUSTOM_CODING_LENGTH
        and data[MAGIC_OFFSET] == CUSTOM_CODING_MAGIC
        and data[SCHEMA_OFFSET] == CUSTOM_CODING_SCHEMA
        and reduce(xor, data, 0) == 0
    )


def decode_custom_coding(data):
    data = bytes(data)
    if len(data) != CUSTOM_CODING_LENGTH:
        raise ValueError("Custom coding requires seven bytes")
    if data[MAGIC_OFFSET] != CUSTOM_CODING_MAGIC or data[SCHEMA_OFFSET] != CUSTOM_CODING_SCHEMA:
        raise ValueError("Unknown custom coding schema")
    if reduce(xor, data, 0):
        raise ValueError("Invalid custom coding checksum")
    values = CustomCoding(data[ENGINE_OFFSET], data[TRANSMISSION_OFFSET], data[FLAGS_OFFSET], data[RESERVED_OFFSET])
    encode_custom_coding(values)
    return values


def custom_coding_masks(
    *,
    engine=None,
    transmission=None,
    gear_frame=None,
    coolant=None,
    transmission_oil=None,
    battery_voltage=None,
    boost_pressure=None,
    fuel_content=None,
    converter_slip=None,
    upper_bc=None,
):
    if all(
        value is None
        for value in (
            engine,
            transmission,
            gear_frame,
            coolant,
            transmission_oil,
            battery_voltage,
            boost_pressure,
            fuel_content,
            converter_slip,
            upper_bc,
        )
    ):
        raise ValueError("Select at least one coding parameter")
    updates = [(MAGIC_OFFSET, 0xFF, CUSTOM_CODING_MAGIC), (SCHEMA_OFFSET, 0xFF, CUSTOM_CODING_SCHEMA)]
    if engine is not None:
        updates.append((ENGINE_OFFSET, 0xFF, _enum_value(engine, ENGINE_TYPES, "engine ECU")))
    if transmission is not None:
        updates.append((TRANSMISSION_OFFSET, 0xFF, _enum_value(transmission, TRANSMISSION_TYPES, "transmission ECU")))
    mask = 0
    value = 0
    for selected, flag in (
        (gear_frame, FLAG_GEAR_FRAME),
        (coolant, FLAG_COOLANT),
        (transmission_oil, FLAG_TRANSMISSION_OIL),
        (battery_voltage, FLAG_BATTERY_VOLTAGE),
        (boost_pressure, FLAG_BOOST_PRESSURE),
        (fuel_content, FLAG_FUEL_CONTENT),
        (converter_slip, FLAG_CONVERTER_SLIP),
        (upper_bc, FLAG_UPPER_BC),
    ):
        if selected is None:
            continue
        if type(selected) is not bool:
            raise ValueError("Coding switches must be on or off")
        mask |= flag
        if selected:
            value |= flag
    if mask:
        updates.append((FLAGS_OFFSET, mask, value))
    return tuple(updates)


def format_custom_coding(**values):
    return "".join(
        f"M {(CUSTOM_CODING_DID << 8) | offset:08X},0001,{mask:02X},{value:02X}\r\n"
        for offset, mask, value in custom_coding_masks(**values)
    )
