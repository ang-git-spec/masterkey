"""``MKEYFILE`` v1 binary record: parsing, serialization, and tag computation.

The keyfile is a fixed 144-byte record defined by architecture Section 7.1. Parsing is
strict: any other size, a wrong marker, non-zero reserved bytes, or out-of-range KDF
parameters is rejected. Field values are never clamped or repaired.

Tag computation is exposed as pure functions so the independent reference generator can
reproduce it without importing the application package.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from masterkey.constants import (
    INTEGRITY_COVERED_BYTES,
    KEYFILE_FORMAT_VERSION,
    KEYFILE_KDF_ID_ARGON2ID,
    KEYFILE_KDF_VERSION_ARGON2ID,
    KEYFILE_MAGIC,
    KEYFILE_SIZE,
    KDF_DEFAULT_MEMORY_COST,
    KDF_DEFAULT_PARALLELISM,
    KDF_DEFAULT_TIME_COST,
    LABEL_KEYFILE_INTEGRITY,
    LABEL_KEYFILE_INTEGRITY_TAG,
    LABEL_KEYFILE_VERIFICATION,
    LABEL_KEYFILE_VERIFICATION_TAG,
    KEY_MATERIAL_SIZE,
    SALT_SIZE,
    TAG_SIZE,
    VERIFICATION_COVERED_BYTES,
)
from masterkey.crypto.hkdf import derive_subkey
from masterkey.crypto.hmac import hmac_sha256
from masterkey.crypto.kdf import validate_kdf_parameters
from masterkey.errors import (
    CODE_UNSUPPORTED_KEYFILE_VERSION,
    KeyfileFormatError,
    UnsupportedVersionError,
)


@dataclass(frozen=True)
class KdfParams:
    """Argon2id parameters stored in a keyfile.

    Attributes:
        time_cost: Iteration count, 3-10 inclusive.
        memory_cost: Memory in KiB, 65536-1048576 inclusive and a multiple of 1024.
        parallelism: Lane count, 1-8 inclusive.
    """

    time_cost: int = KDF_DEFAULT_TIME_COST
    memory_cost: int = KDF_DEFAULT_MEMORY_COST
    parallelism: int = KDF_DEFAULT_PARALLELISM

    def __post_init__(self) -> None:
        """Validate the parameters against the approved ranges."""
        validate_kdf_parameters(self.time_cost, self.memory_cost, self.parallelism)


@dataclass(frozen=True)
class VerificationRecord:
    """The standalone verification record embedded in a keyfile.

    Attributes:
        tag: The keyfile's 32-byte ``verification_tag``.
        covered_bytes: The byte range covered by the verification tag (0-79).
    """

    tag: bytes
    covered_bytes: range = field(default_factory=lambda: range(0, VERIFICATION_COVERED_BYTES))

    def __post_init__(self) -> None:
        """Validate the tag length and covered range."""
        if not isinstance(self.tag, bytes) or len(self.tag) != TAG_SIZE:
            raise KeyfileFormatError()
        if self.covered_bytes != range(0, VERIFICATION_COVERED_BYTES):
            raise KeyfileFormatError()

    def __repr__(self) -> str:
        """Return a redacted representation that never contains the tag."""
        return "VerificationRecord(tag=<redacted>, covered_bytes=0-79)"


@dataclass(frozen=True)
class Keyfile:
    """A parsed or to-be-written ``MKEYFILE`` v1 record.

    Attributes:
        magic: Exactly ``b"MKEYFILE"``.
        format_version: Exactly 1.
        flags: Exactly 0.
        kdf_id: Exactly 1 (Argon2id).
        kdf_version: Exactly 19 (Argon2 v1.3).
        time_cost: Argon2id iteration count.
        memory_cost: Argon2id memory in KiB.
        parallelism: Argon2id lane count.
        salt: 16-byte per-keyfile CSPRNG salt.
        key_material: 32-byte CSPRNG key material (``K_kf``).
        verification_tag: 32-byte HMAC-SHA-256 verification tag.
        integrity_tag: 32-byte HMAC-SHA-256 integrity tag.
    """

    magic: bytes = KEYFILE_MAGIC
    format_version: int = KEYFILE_FORMAT_VERSION
    flags: int = 0
    kdf_id: int = KEYFILE_KDF_ID_ARGON2ID
    kdf_version: int = KEYFILE_KDF_VERSION_ARGON2ID
    time_cost: int = KDF_DEFAULT_TIME_COST
    memory_cost: int = KDF_DEFAULT_MEMORY_COST
    parallelism: int = KDF_DEFAULT_PARALLELISM
    salt: bytes = b""
    key_material: bytes = b""
    verification_tag: bytes = b"\x00" * TAG_SIZE
    integrity_tag: bytes = b"\x00" * TAG_SIZE

    def __post_init__(self) -> None:
        """Validate every field against the ``MKEYFILE`` v1 contract.

        Raises:
            KeyfileFormatError: On a structural violation.
            UnsupportedVersionError: On an unsupported format or KDF version.
        """
        if not isinstance(self.magic, bytes) or self.magic != KEYFILE_MAGIC:
            raise KeyfileFormatError()
        if self.format_version != KEYFILE_FORMAT_VERSION:
            raise UnsupportedVersionError(code=CODE_UNSUPPORTED_KEYFILE_VERSION)
        if self.flags != 0:
            raise KeyfileFormatError()
        if self.kdf_id != KEYFILE_KDF_ID_ARGON2ID:
            raise UnsupportedVersionError()
        if self.kdf_version != KEYFILE_KDF_VERSION_ARGON2ID:
            raise UnsupportedVersionError()
        validate_kdf_parameters(self.time_cost, self.memory_cost, self.parallelism)
        if not isinstance(self.salt, bytes) or len(self.salt) != SALT_SIZE:
            raise KeyfileFormatError()
        if not isinstance(self.key_material, bytes) or len(self.key_material) != KEY_MATERIAL_SIZE:
            raise KeyfileFormatError()
        for tag in (self.verification_tag, self.integrity_tag):
            if not isinstance(tag, bytes) or len(tag) != TAG_SIZE:
                raise KeyfileFormatError()

    @property
    def kdf_params(self) -> KdfParams:
        """Return the stored KDF parameters as a value object."""
        return KdfParams(
            time_cost=self.time_cost,
            memory_cost=self.memory_cost,
            parallelism=self.parallelism,
        )

    @property
    def verification_record(self) -> VerificationRecord:
        """Return the embedded standalone verification record."""
        return VerificationRecord(tag=self.verification_tag)

    def to_bytes(self) -> bytes:
        """Serialize the record to exactly 144 bytes.

        Returns:
            The canonical ``MKEYFILE`` v1 byte string.
        """
        return serialize_keyfile(self)

    def __repr__(self) -> str:
        """Return a redacted representation without key material or tags."""
        return (
            "Keyfile(magic=b'MKEYFILE', format_version=1, kdf_id=1, kdf_version=19, "
            f"time_cost={self.time_cost}, memory_cost={self.memory_cost}, "
            f"parallelism={self.parallelism}, salt=<redacted>, key_material=<redacted>, "
            "verification_tag=<redacted>, integrity_tag=<redacted>)"
        )


def _pack_u16(value: int) -> bytes:
    """Return ``value`` as two big-endian bytes."""
    return struct.pack(">H", value)


def _pack_u32(value: int) -> bytes:
    """Return ``value`` as four big-endian bytes."""
    return struct.pack(">I", value)


def serialize_keyfile(keyfile: Keyfile) -> bytes:
    """Serialize a keyfile to the canonical 144-byte record.

    Parameters:
        keyfile: Keyfile value to serialize.

    Returns:
        Exactly 144 bytes. Reserved bytes are zero.

    Raises:
        KeyfileFormatError: If the value violates the v1 contract.
        UnsupportedVersionError: On an unsupported format or KDF version.
    """
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    record = bytearray(KEYFILE_SIZE)
    record[0:8] = keyfile.magic
    record[8:10] = _pack_u16(keyfile.format_version)
    record[10:12] = _pack_u16(keyfile.flags)
    record[12] = keyfile.kdf_id
    record[13] = keyfile.kdf_version
    record[14:16] = b"\x00\x00"
    record[16:20] = _pack_u32(keyfile.time_cost)
    record[20:24] = _pack_u32(keyfile.memory_cost)
    record[24] = keyfile.parallelism
    record[25:32] = b"\x00" * 7
    record[32:48] = keyfile.salt
    record[48:80] = keyfile.key_material
    record[80:112] = keyfile.verification_tag
    record[112:144] = keyfile.integrity_tag
    return bytes(record)


def parse_keyfile(data: bytes) -> Keyfile:
    """Parse and structurally validate a 144-byte ``MKEYFILE`` v1 record.

    Parameters:
        data: Raw keyfile bytes.

    Returns:
        The parsed keyfile value.

    Raises:
        KeyfileFormatError: If the size, marker, flags, reserved bytes, lengths, or KDF
            parameters are invalid.
        UnsupportedVersionError: If the format version or KDF identifier/version is not
            supported.
        TypeError: If ``data`` is not ``bytes``.
    """
    if not isinstance(data, bytes):
        raise TypeError("keyfile data must be bytes")
    if len(data) != KEYFILE_SIZE:
        raise KeyfileFormatError()

    if data[0:8] != KEYFILE_MAGIC:
        raise KeyfileFormatError()

    (format_version,) = struct.unpack_from(">H", data, 8)
    if format_version != KEYFILE_FORMAT_VERSION:
        raise UnsupportedVersionError(code=CODE_UNSUPPORTED_KEYFILE_VERSION)

    (flags,) = struct.unpack_from(">H", data, 10)
    if flags != 0:
        raise KeyfileFormatError()

    kdf_id = data[12]
    if kdf_id != KEYFILE_KDF_ID_ARGON2ID:
        raise UnsupportedVersionError()
    kdf_version = data[13]
    if kdf_version != KEYFILE_KDF_VERSION_ARGON2ID:
        raise UnsupportedVersionError()

    if data[14:16] != b"\x00\x00" or data[25:32] != b"\x00" * 7:
        raise KeyfileFormatError()

    (time_cost,) = struct.unpack_from(">I", data, 16)
    (memory_cost,) = struct.unpack_from(">I", data, 20)
    parallelism = data[24]

    return Keyfile(
        magic=data[0:8],
        format_version=format_version,
        flags=flags,
        kdf_id=kdf_id,
        kdf_version=kdf_version,
        time_cost=time_cost,
        memory_cost=memory_cost,
        parallelism=parallelism,
        salt=data[32:48],
        key_material=data[48:80],
        verification_tag=data[80:112],
        integrity_tag=data[112:144],
    )


def compute_integrity_tag(key_material: bytes, salt: bytes, covered_prefix: bytes) -> bytes:
    """Compute the keyfile integrity tag over bytes 0-111.

    Parameters:
        key_material: The 32-byte ``K_kf``.
        salt: The 16-byte keyfile salt.
        covered_prefix: Bytes 0-111 of the record, excluding the integrity tag.

    Returns:
        The 32-byte HMAC-SHA-256 integrity tag.

    Raises:
        ValueError: If ``covered_prefix`` is not exactly 112 bytes.
    """
    if len(covered_prefix) != INTEGRITY_COVERED_BYTES:
        raise ValueError("integrity tag covers exactly 112 bytes")
    k_int = derive_subkey(key_material, salt, LABEL_KEYFILE_INTEGRITY)
    return hmac_sha256(k_int, LABEL_KEYFILE_INTEGRITY_TAG + covered_prefix)


def compute_verification_tag(
    k_pw: bytes,
    key_material: bytes,
    salt: bytes,
    covered_prefix: bytes,
) -> bytes:
    """Compute the keyfile verification tag over bytes 0-79.

    Parameters:
        k_pw: The 32-byte Argon2id passphrase key.
        key_material: The 32-byte ``K_kf``.
        salt: The 16-byte keyfile salt.
        covered_prefix: Bytes 0-79 of the record.

    Returns:
        The 32-byte HMAC-SHA-256 verification tag.

    Raises:
        ValueError: If ``covered_prefix`` is not exactly 80 bytes.
    """
    if len(covered_prefix) != VERIFICATION_COVERED_BYTES:
        raise ValueError("verification tag covers exactly 80 bytes")
    k_verify = derive_subkey(k_pw + key_material, salt, LABEL_KEYFILE_VERIFICATION)
    return hmac_sha256(k_verify, LABEL_KEYFILE_VERIFICATION_TAG + covered_prefix)
