"""Cluster level-3 authentication with the RSA key imported from SGIDC.AS2.

The cluster expects an RSA-512 signature over the MD5 digest of the 4-byte user
ID, the serial-number tail and the 8-byte seed. The key is imported once from
the SP-Daten catalog, so authentication uses no EDIABAS, WinKFP or Wine runtime.
"""

from dataclasses import dataclass, field
from pathlib import Path
import hashlib
import json
import os

FAMILIES = ("KOMB60", "KOMBI6")
KEY_FORMAT = "cluster-rsa-private-v1"
KEY_LEVEL = 3
KEY_EXPONENT = 7
DEFAULT_KEY = Path(__file__).resolve().parent.parent / "keys" / "cluster-level3.json"


def encode_limbs(value, count=16):
    """Least significant 32-bit word first; bytes within each word big endian."""
    if not 0 <= value < 1 << (32 * count):
        raise ValueError("RSA value does not fit the key buffer")
    return b"".join(((value >> (32 * i)) & 0xFFFFFFFF).to_bytes(4, "big") for i in range(count))


def decode_limbs(data):
    if len(data) % 4:
        raise ValueError("RSA buffer must contain complete 32-bit words")
    return sum(int.from_bytes(data[i : i + 4], "big") << (8 * i) for i in range(0, len(data), 4))


@dataclass(frozen=True)
class PublicKey:
    modulus: int
    exponent: int = KEY_EXPONENT
    level: int = KEY_LEVEL

    @property
    def fingerprint(self):
        return hashlib.sha256(self.modulus.to_bytes(64, "big")).hexdigest()


@dataclass(frozen=True)
class PrivateKey:
    public: PublicKey
    private_exponent: int = field(repr=False)

    def validate(self):
        modulus, exponent, private = self.public.modulus, self.public.exponent, self.private_exponent
        if modulus.bit_length() != 512 or not modulus & 1 or exponent != KEY_EXPONENT or self.public.level != KEY_LEVEL:
            raise ValueError("Cluster authentication requires RSA-512, exponent 7, level 3")
        if not 1 < private < modulus:
            raise ValueError("Invalid private RSA exponent")
        for message in (2, 0x123456789ABCDEF, modulus - 2):
            if pow(pow(message, private, modulus), exponent, modulus) != message:
                raise ValueError("Private exponent does not match the public key")


def key_path():
    configured = os.environ.get("CLUSTER_FLASHER_KEY")
    return Path(configured).expanduser() if configured else DEFAULT_KEY


def _integer(entry, name):
    item = entry.get(name)
    if not isinstance(item, str) or len(item) > 130:
        raise ValueError(f"{name}: expected a hexadecimal string with a 0x prefix")
    return int(item, 0)


def load_keys(path=None):
    path = Path(path) if path is not None else key_path()
    if not path.is_file():
        raise RuntimeError(
            f"Level-3 authentication key {path} is missing; import it from SGIDC.AS2 with "
            "python -m src.catalog --catalog SGIDC.AS2 --winkfpt winkfpt.exe"
        )
    if path.stat().st_size > 16384:
        raise ValueError("Authentication key file is too large")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("format") != KEY_FORMAT:
        raise ValueError(f"Authentication key file must use {KEY_FORMAT}")
    if value.get("level") != KEY_LEVEL or value.get("public_exponent") != KEY_EXPONENT:
        raise ValueError("Authentication key requires RSA-512, exponent 7, level 3")
    entries = value.get("keys")
    if not isinstance(entries, dict) or set(entries) != set(FAMILIES):
        raise ValueError(f"Authentication key file must contain exactly {', '.join(FAMILIES)}")
    keys = {}
    for family in FAMILIES:
        item = entries[family]
        if not isinstance(item, dict):
            raise ValueError(f"{family}: invalid key entry")
        key = PrivateKey(PublicKey(_integer(item, "modulus")), _integer(item, "private_exponent"))
        key.validate()
        keys[family] = key
    return keys


def family_for(profile):
    generation = getattr(profile, "generation", None)
    if generation not in (1, 2, 3):
        raise ValueError("Unknown cluster generation for level-3 authentication")
    return "KOMBI6" if generation == 3 else "KOMB60"


def authentication_digest(user_id, serial_tail, seed):
    if (len(user_id), len(seed)) != (4, 8) or not 1 <= len(serial_tail) <= 8:
        raise ValueError("Authentication requires a 4-byte user ID, 1..8 serial bytes and 8 seed bytes")
    return hashlib.md5(user_id + serial_tail + seed, usedforsecurity=False).digest()


def signed_payload(key, user_id, serial_tail, seed):
    digest = authentication_digest(user_id, serial_tail, seed)
    signature = pow(int.from_bytes(digest, "little"), key.private_exponent, key.public.modulus)
    # The leading dword is the limb count, not the byte count and not an EDIABAS header.
    return b"\0\0\0\x10" + encode_limbs(signature)


def authenticate(jobs, profile, keys=None, nonce=None):
    """Authenticate level 3 once; a rejected key is never retried or fabricated."""
    keys = load_keys() if keys is None else keys
    family = family_for(profile)
    key = keys[family]
    key.validate()
    serial = jobs.serial_number()
    serial_tail = serial[5:10].encode("ascii")
    user_id = os.urandom(4) if nonce is None else bytes(nonce)
    if len(user_id) != 4:
        raise ValueError("Authentication user ID must contain 4 bytes")
    seed = jobs.request_authentication(KEY_LEVEL, int.from_bytes(user_id, "big"))
    jobs.log(f"Level-3 authentication ({family}): requesting signed response")
    response = signed_payload(key, user_id, serial_tail, seed)
    result = jobs.authenticate(response)
    if result != b"\x01":
        raise RuntimeError("The cluster did not accept level-3 authentication")
    jobs.log("Level-3 authentication confirmed by the cluster.")
    return {
        "status": "authenticated",
        "level": KEY_LEVEL,
        "family": family,
        "public_key_sha256": key.public.fingerprint,
        "user_id": user_id.hex(),
        "serial_tail": serial_tail.decode("ascii", errors="replace"),
    }
