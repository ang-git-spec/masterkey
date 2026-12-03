"""Standalone reference implementation for MasterKey v1 test vectors.

This module intentionally does NOT import ``src/masterkey``. It reimplements
``idnorm-v1``, ``policy-encode-v1``, the ``MKEYFILE`` v1 tag computation, and
``pwdgen-v1`` from the approved documents so that vectors are independent of the code
under test.

Argon2id is taken from the ``cryptography`` library here (a different binding from the
``argon2-cffi`` dependency used by the application) to keep the vector KDF path
independent. Both implement the same standardized Argon2id.

Only synthetic passphrases, identifiers, and key material may be used with this tool.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import unicodedata
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"MKEYFILE"
FORMAT_VERSION = 1
KDF_ID = 1
KDF_VERSION = 19
KEYFILE_SIZE = 144

UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
LOWER = "abcdefghijklmnopqrstuvwxyz"
DIGITS = "0123456789"
SYMBOLS = "!#$%&()*+,-./:;<=>?@[]^_{|}~"

CATEGORY_SETS = {"upper": UPPER, "lower": LOWER, "digits": DIGITS, "symbols": SYMBOLS}
CATEGORY_ORDER = ("upper", "lower", "digits", "symbols")

LABEL_SALT_PREFIX = b"MasterKey/v1/hkdf-salt"
LABEL_INTEGRITY = b"MasterKey/v1/keyfile-integrity"
LABEL_VERIFICATION = b"MasterKey/v1/keyfile-verification"
LABEL_GENERATION = b"MasterKey/v1/password-generation"
LABEL_STREAM = b"MasterKey/v1/password-stream"
LABEL_INTEGRITY_TAG = b"MasterKey/v1/keyfile-integrity-tag"
LABEL_VERIFICATION_TAG = b"MasterKey/v1/keyfile-verification-tag"

WHITE_SPACE = frozenset(
    {
        *range(0x0009, 0x000E),
        0x0020,
        0x0085,
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x2028,
        0x2029,
        0x202F,
        0x205F,
        0x3000,
    }
)


def trim_white_space(text: str) -> str:
    """Trim leading and trailing Unicode White_Space characters."""
    start = 0
    end = len(text)
    while start < end and ord(text[start]) in WHITE_SPACE:
        start += 1
    while end > start and ord(text[end - 1]) in WHITE_SPACE:
        end -= 1
    return text[start:end]


def idnorm(text: str, max_codepoints: int) -> bytes:
    """Apply ``idnorm-v1`` and return canonical UTF-8 bytes."""
    trimmed = trim_white_space(text)
    if not trimmed:
        raise ValueError("ID_EMPTY")
    for char in trimmed:
        codepoint = ord(char)
        if codepoint <= 0x1F or codepoint == 0x7F or 0x80 <= codepoint <= 0x9F:
            raise ValueError("ID_CONTROL")
    if len(trimmed) > max_codepoints:
        raise ValueError("ID_TOO_LONG")
    result = unicodedata.normalize("NFC", unicodedata.normalize("NFKC", trimmed).casefold())
    encoded = result.encode("utf-8")
    if len(encoded) > 4096:
        raise ValueError("ID_TOO_LONG")
    return encoded


def policy_flags(categories: list[str]) -> int:
    """Return the ``policy-encode-v1`` category flag byte."""
    bits = 0
    for index, name in enumerate(CATEGORY_ORDER):
        if name in categories:
            bits |= 1 << index
    return bits


def encode_policy(policy: dict[str, Any]) -> bytes:
    """Encode a semantic policy dictionary as canonical ``policy-encode-v1`` bytes."""
    categories = policy["categories"]
    minimums = policy["minimums"]
    enabled = [name for name in CATEGORY_ORDER if name in categories]
    enabled_chars: set[str] = set()
    for name in enabled:
        enabled_chars.update(CATEGORY_SETS[name])
    excluded = sorted({ord(char) for char in policy.get("excluded", []) if char in enabled_chars})
    encoded = bytearray(
        struct.pack(
            ">BBBBBBBH",
            policy["length"],
            policy_flags(categories),
            minimums["upper"],
            minimums["lower"],
            minimums["digits"],
            minimums["symbols"],
            policy.get("symbol_set_id", 1),
            len(excluded),
        )
    )
    for codepoint in excluded:
        encoded += struct.pack(">I", codepoint)
    return bytes(encoded)


def salt_ctx(keyfile_salt: bytes, label: bytes) -> bytes:
    """Return ``SHA-256(prefix || keyfile_salt || label)``."""
    return hashlib.sha256(LABEL_SALT_PREFIX + keyfile_salt + label).digest()


def derive_subkey(ikm: bytes, keyfile_salt: bytes, label: bytes, length: int = 32) -> bytes:
    """Derive a subkey with HKDF-SHA-256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt_ctx(keyfile_salt, label),
        info=label,
    ).derive(ikm)


def argon2id_k_pw(secret: bytes, salt: bytes, params: dict[str, int]) -> bytes:
    """Derive ``K_pw`` with the ``cryptography`` Argon2id implementation."""
    return Argon2id(
        salt=salt,
        length=32,
        iterations=params["time_cost"],
        lanes=params["parallelism"],
        memory_cost=params["memory_cost"],
    ).derive(secret)


def integrity_tag(key_material: bytes, keyfile_salt: bytes, covered: bytes) -> bytes:
    """Compute the keyfile integrity tag over bytes 0-111."""
    key = derive_subkey(key_material, keyfile_salt, LABEL_INTEGRITY)
    return hmac.new(key, LABEL_INTEGRITY_TAG + covered, hashlib.sha256).digest()


def verification_tag(
    k_pw: bytes,
    key_material: bytes,
    keyfile_salt: bytes,
    covered: bytes,
) -> bytes:
    """Compute the keyfile verification tag over bytes 0-79."""
    key = derive_subkey(k_pw + key_material, keyfile_salt, LABEL_VERIFICATION)
    return hmac.new(key, LABEL_VERIFICATION_TAG + covered, hashlib.sha256).digest()


def keyfile_header(
    salt: bytes,
    key_material: bytes,
    params: dict[str, int],
) -> bytes:
    """Build bytes 0-79 of the keyfile (header, salt, and key material)."""
    record = bytearray(KEYFILE_SIZE)
    record[0:8] = MAGIC
    record[8:10] = struct.pack(">H", FORMAT_VERSION)
    record[10:12] = struct.pack(">H", 0)
    record[12] = KDF_ID
    record[13] = KDF_VERSION
    record[16:20] = struct.pack(">I", params["time_cost"])
    record[20:24] = struct.pack(">I", params["memory_cost"])
    record[24] = params["parallelism"]
    record[32:48] = salt
    record[48:80] = key_material
    return bytes(record[:80])


def build_keyfile(
    passphrase: str,
    salt: bytes,
    key_material: bytes,
    params: dict[str, int],
) -> bytes:
    """Build a complete 144-byte keyfile for synthetic vector input."""
    secret = unicodedata.normalize("NFC", passphrase).encode("utf-8")
    k_pw = argon2id_k_pw(secret, salt, params)
    header = keyfile_header(salt, key_material, params)
    vtag = verification_tag(k_pw, key_material, salt, header)
    with_verification = header + vtag
    itag = integrity_tag(key_material, salt, with_verification)
    return with_verification + itag


def context(service: bytes, account: bytes, policy: bytes, algorithm_version: int = 1) -> bytes:
    """Encode the generation context."""
    return (
        struct.pack(">I", len(service))
        + service
        + struct.pack(">I", len(account))
        + account
        + struct.pack(">I", len(policy))
        + policy
        + struct.pack(">H", algorithm_version)
    )


def stream_block(k_gen: bytes, ctx: bytes, phase: int, counter: int) -> bytes:
    """Return one 32-byte keystream block."""
    message = LABEL_STREAM + bytes((phase,)) + ctx + struct.pack(">Q", counter)
    return hmac.new(k_gen, message, hashlib.sha256).digest()


class Stream:
    """Deterministic keystream for one phase."""

    def __init__(self, k_gen: bytes, ctx: bytes, phase: int) -> None:
        self.k_gen = k_gen
        self.ctx = ctx
        self.phase = phase
        self.counter = 0
        self.words: list[int] = []
        self.index = 8
        self.consumed: list[int] = []

    def next_word(self) -> int:
        """Return the next 32-bit word."""
        if self.index >= 8:
            block = stream_block(self.k_gen, self.ctx, self.phase, self.counter)
            self.counter += 1
            self.words = list(struct.unpack(">8I", block))
            self.index = 0
        value = self.words[self.index]
        self.index += 1
        self.consumed.append(value)
        return value

    def uniform_index(self, n: int) -> int:
        """Return an unbiased index in ``[0, n)``."""
        limit = 2**32 - (2**32 % n)
        while True:
            value = self.next_word()
            if value < limit:
                return value % n


def allowed_sets(policy: dict[str, Any]) -> dict[str, list[str]]:
    """Return sorted allowed sets for enabled categories after exclusions."""
    excluded = set(policy.get("excluded", []))
    result: dict[str, list[str]] = {}
    for name in CATEGORY_ORDER:
        if name in policy["categories"]:
            result[name] = sorted(set(CATEGORY_SETS[name]) - excluded)
    return result


def generate(
    k_gen: bytes,
    service: bytes,
    account: bytes,
    policy: dict[str, Any],
    algorithm_version: int = 1,
) -> dict[str, Any]:
    """Generate a password and return all intermediate values."""
    policy_bytes = encode_policy(policy)
    ctx = context(service, account, policy_bytes, algorithm_version)
    fill = Stream(k_gen, ctx, 0x01)
    shuffle = Stream(k_gen, ctx, 0x02)
    sets = allowed_sets(policy)
    union = sorted({char for chars in sets.values() for char in chars})
    minimums = policy["minimums"]

    slots: list[str] = []
    for name in CATEGORY_ORDER:
        if name not in sets:
            continue
        chars = sets[name]
        for _ in range(minimums[name]):
            slots.append(chars[fill.uniform_index(len(chars))])
    for _ in range(policy["length"] - len(slots)):
        slots.append(union[fill.uniform_index(len(union))])

    pre_shuffle = "".join(slots)
    for index in range(len(slots) - 1, 0, -1):
        swap = shuffle.uniform_index(index + 1)
        slots[index], slots[swap] = slots[swap], slots[index]

    return {
        "policy_canonical_hex": policy_bytes.hex(),
        "ctx_hex": ctx.hex(),
        "fill_words_hex": b"".join(struct.pack(">I", word) for word in fill.consumed).hex(),
        "shuffle_words_hex": b"".join(struct.pack(">I", word) for word in shuffle.consumed).hex(),
        "pre_shuffle": pre_shuffle,
        "password": "".join(slots),
    }
