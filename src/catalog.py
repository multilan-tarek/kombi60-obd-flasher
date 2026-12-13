"""Read-only SGIDC/SGIDD AS2 parser and one-time import of the cluster RSA keys.

The catalog stores both key buffers wrapped with 3DES-EDE-ECB. WinKFP is only
read, never executed: its exact SHA-256 guards the six scattered key words that
form the catalog wrapping key.
"""

from dataclasses import dataclass
from pathlib import Path
import argparse
import hashlib
import json
import os
import re

from Crypto.Cipher import DES3

from .authentication import DEFAULT_KEY, FAMILIES, KEY_EXPONENT, KEY_FORMAT, KEY_LEVEL, PrivateKey, PublicKey
from .authentication import decode_limbs

MAX_CATALOG_BYTES = 4 * 1024 * 1024
MAX_WINKFP_BYTES = 32 * 1024 * 1024
SUPPORTED_WINKFP = {
    "d19106c4aca96aa9eb455ae3d457a16b460e2d3225578cbad3ff9fd0d52eca6b": (
        0x2615C0,
        0x2615C8,
        0x2615B8,
        0x2615D0,
        0x2615B0,
        0x2615D8,
    ),
}


@dataclass(frozen=True)
class SgidEntry:
    name: str
    line: int
    payload: str


@dataclass(frozen=True)
class SgidCatalog:
    path: Path
    sha256: str
    level: int
    version: str
    entries: tuple

    def matching(self, name):
        return tuple(entry for entry in self.entries if entry.name == name.upper())


def read_catalog(path):
    path = Path(path).resolve()
    if path.stat().st_size > MAX_CATALOG_BYTES:
        raise ValueError("AS2 catalog is too large (maximum 4 MiB)")
    raw = path.read_bytes()
    try:
        source = raw.decode("ascii")
    except UnicodeError:
        raise ValueError("AS2 catalog must contain ASCII text") from None
    directives, entries = {}, []
    for number, raw_line in enumerate(source.splitlines(), 1):
        line = raw_line.partition(";")[0].strip()
        if not line:
            continue
        if len(line) > 8192:
            raise ValueError(f"AS2 line {number} is too long")
        parts = line.split(maxsplit=2)
        if parts[0] == "$K":
            if (
                len(parts) != 3
                or not re.fullmatch(r"[A-Za-z0-9_]+", parts[1])
                or not re.fullmatch(r"[A-Za-z0-9]+", parts[2])
            ):
                raise ValueError(f"Corrupt AS2 entry on line {number}")
            entries.append(SgidEntry(parts[1].upper(), number, parts[2]))
            if len(entries) > 10000:
                raise ValueError("AS2 contains too many entries")
        elif len(parts) >= 2 and re.fullmatch(r"\$[LVG]", parts[0]):
            if len(parts) != 2 or parts[0] in directives:
                raise ValueError(f"Invalid AS2 metadata on line {number}")
            directives[parts[0]] = parts[1]
        else:
            raise ValueError(f"Unknown AS2 line {number}")
    if directives.get("$L") not in ("3", "4") or not entries:
        raise ValueError("AS2 is not a supported level-3 or level-4 catalog")
    return SgidCatalog(
        path, hashlib.sha256(raw).hexdigest(), int(directives["$L"]), directives.get("$V", ""), tuple(entries)
    )


def wrapping_key(winkfp_path):
    path = Path(winkfp_path).resolve()
    if path.stat().st_size > MAX_WINKFP_BYTES:
        raise ValueError("WinKFP executable is too large")
    binary = path.read_bytes()
    offsets = SUPPORTED_WINKFP.get(hashlib.sha256(binary).hexdigest())
    if offsets is None:
        raise ValueError("This WinKFP version has not been analysed; the catalog wrapping key cannot be derived")
    return b"".join(binary[offset : offset + 4] for offset in offsets)


def unwrap_entry(payload, key):
    material = bytes.fromhex(payload[8:])
    # Observed records carry one encoding byte before the 136 ciphertext bytes.
    ciphertext = material[1:] if len(material) == 137 else material
    if len(ciphertext) != 136:
        raise ValueError("Unsupported AS2 key record length")
    plaintext = DES3.new(key, DES3.MODE_ECB).decrypt(ciphertext)
    if plaintext[:4] != b"\0\0\0\x10" or plaintext[68:72] != b"\0\0\0\x10":
        raise ValueError("AS2 record did not decrypt to an RSA-512 key pair")
    public = PublicKey(decode_limbs(plaintext[4:68]))
    private = PrivateKey(public, decode_limbs(plaintext[72:136]))
    private.validate()
    return private


def extract_keys(catalog_path, winkfp_path):
    catalog = read_catalog(catalog_path)
    key = wrapping_key(winkfp_path)
    keys, records = {}, []
    for family in FAMILIES:
        matches = catalog.matching(family)
        if len(matches) != 1:
            raise ValueError(f"AS2 must contain exactly one {family} entry")
        keys[family] = unwrap_entry(matches[0].payload, key)
        records.append({"family": family, "line": matches[0].line})
    provenance = {
        "catalog": str(catalog.path),
        "catalog_sha256": catalog.sha256,
        "catalog_level": catalog.level,
        "winkfp_sha256": hashlib.sha256(Path(winkfp_path).read_bytes()).hexdigest(),
        "decryption": "3des-ede-ecb",
        "records": records,
    }
    return keys, provenance


def import_keys(catalog_path, winkfp_path, output=None):
    keys, provenance = extract_keys(catalog_path, winkfp_path)
    output = Path(output).expanduser().resolve() if output is not None else DEFAULT_KEY
    if output in {Path(catalog_path).resolve(), Path(winkfp_path).resolve()}:
        raise ValueError("Key output must not replace a source file")
    value = {
        "format": KEY_FORMAT,
        "level": KEY_LEVEL,
        "public_exponent": KEY_EXPONENT,
        "keys": {
            family: {
                "modulus": hex(item.public.modulus),
                "private_exponent": hex(item.private_exponent),
                "public_key_sha256": item.public.fingerprint,
            }
            for family, item in keys.items()
        },
        "provenance": provenance,
    }
    output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    # Exclusive creation with owner-only access; an existing key is not overwritten.
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(json.dumps(value, indent=2) + "\n")
    except BaseException:
        output.unlink()
        raise
    return {**provenance, "output": str(output)}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Import the cluster level-3 key from SGIDC.AS2")
    parser.add_argument("--catalog", required=True, type=Path, help="SGIDC/SGIDD AS2 catalog")
    parser.add_argument("--winkfpt", required=True, type=Path, help="winkfpt.exe used only to derive the wrapping key")
    parser.add_argument("--output", type=Path, default=DEFAULT_KEY, help=f"key file (default: {DEFAULT_KEY})")
    arguments = parser.parse_args(argv)
    try:
        result = import_keys(arguments.catalog, arguments.winkfpt, arguments.output)
    except (OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")
    print(f"Imported {', '.join(record['family'] for record in result['records'])} to {result['output']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
