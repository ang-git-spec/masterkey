"""Strict ``vault-format-v1`` envelope parsing, validation, and serialization."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from masterkey.constants import (
    GENERATION_MIN,
    KEYFILE_KDF_ID_ARGON2ID,
    KEYFILE_KDF_VERSION_ARGON2ID,
    MAX_GENERATION,
    VAULT_AAD_SIZE,
    VAULT_CIPHER,
    VAULT_ENVELOPE_VERSION,
    VAULT_FORMAT,
    VAULT_MAX_FILE_BYTES,
)
from masterkey.errors import (
    CODE_UNSUPPORTED_VAULT_VERSION,
    MasterKeyError,
    UnsupportedVersionError,
    VaultFormatError,
)
from masterkey.keyfile.format import Keyfile
from masterkey.vault import json_strict
from masterkey.vault.aad import build_vault_aad

_VAULT_FIELDS = (
    "format",
    "envelope_version",
    "cipher",
    "vault_id",
    "generation",
    "keyfile_id",
    "kdf",
    "nonce",
    "ciphertext",
    "tag",
)
_KDF_FIELDS = ("id", "version", "time_cost", "memory_cost", "parallelism")


@dataclass(frozen=True)
class KdfProfile:
    """KDF metadata stored in a vault or backup envelope."""

    id: int
    version: int
    time_cost: int
    memory_cost: int
    parallelism: int

    def __post_init__(self) -> None:
        """Validate the exact Argon2id identifier and parameter ranges."""
        if (
            not isinstance(self.id, int)
            or isinstance(self.id, bool)
            or self.id != KEYFILE_KDF_ID_ARGON2ID
        ):
            raise VaultFormatError()
        if (
            not isinstance(self.version, int)
            or isinstance(self.version, bool)
            or self.version != KEYFILE_KDF_VERSION_ARGON2ID
        ):
            raise UnsupportedVersionError()
        from masterkey.crypto.kdf import validate_kdf_parameters

        try:
            validate_kdf_parameters(self.time_cost, self.memory_cost, self.parallelism)
        except MasterKeyError as exc:
            raise VaultFormatError() from exc

    @classmethod
    def from_keyfile(cls, keyfile: Keyfile) -> "KdfProfile":
        """Build the exact KDF profile recorded by a keyfile."""
        if not isinstance(keyfile, Keyfile):
            raise TypeError("keyfile must be a Keyfile")
        return cls(
            id=keyfile.kdf_id,
            version=keyfile.kdf_version,
            time_cost=keyfile.time_cost,
            memory_cost=keyfile.memory_cost,
            parallelism=keyfile.parallelism,
        )


@dataclass(frozen=True)
class VaultEnvelope:
    """A validated vault envelope value."""

    format: str
    envelope_version: int
    cipher: str
    vault_id: bytes
    generation: int
    keyfile_id: bytes
    kdf: KdfProfile
    nonce: bytes
    ciphertext: bytes
    tag: bytes

    def __post_init__(self) -> None:
        """Validate every envelope field."""
        if self.format != VAULT_FORMAT:
            raise VaultFormatError()
        if not isinstance(self.envelope_version, int) or isinstance(
            self.envelope_version, bool
        ):
            raise VaultFormatError()
        if self.envelope_version != VAULT_ENVELOPE_VERSION:
            raise UnsupportedVersionError(code=CODE_UNSUPPORTED_VAULT_VERSION)
        if self.cipher != VAULT_CIPHER:
            raise VaultFormatError()
        if not isinstance(self.vault_id, bytes) or len(self.vault_id) != 16:
            raise VaultFormatError()
        if (
            not isinstance(self.generation, int)
            or isinstance(self.generation, bool)
            or not (GENERATION_MIN <= self.generation <= MAX_GENERATION)
        ):
            raise VaultFormatError()
        if not isinstance(self.keyfile_id, bytes) or len(self.keyfile_id) != 32:
            raise VaultFormatError()
        if not isinstance(self.kdf, KdfProfile):
            raise VaultFormatError()
        if not isinstance(self.nonce, bytes) or len(self.nonce) != 12:
            raise VaultFormatError()
        if not isinstance(self.ciphertext, bytes):
            raise VaultFormatError()
        if not isinstance(self.tag, bytes) or len(self.tag) != 16:
            raise VaultFormatError()

    @property
    def vault_id_hex(self) -> str:
        """Return the lowercase hexadecimal vault identifier."""
        return self.vault_id.hex()

    @property
    def keyfile_id_hex(self) -> str:
        """Return the lowercase hexadecimal keyfile identifier."""
        return self.keyfile_id.hex()

    def associated_data(self) -> bytes:
        """Build and length-check the 91-byte associated data."""
        aad = build_vault_aad(
            self.envelope_version,
            self.vault_id,
            self.generation,
            self.keyfile_id,
            self.kdf.id,
            self.kdf.version,
            self.kdf.time_cost,
            self.kdf.memory_cost,
            self.kdf.parallelism,
        )
        if len(aad) != VAULT_AAD_SIZE:
            raise VaultFormatError()
        return aad

    def validate_against_keyfile(self, keyfile: Keyfile) -> None:
        """Require the envelope keyfile identity and KDF to equal the loaded keyfile."""
        if not isinstance(keyfile, Keyfile):
            raise TypeError("keyfile must be a Keyfile")
        expected_id = hashlib.sha256(keyfile.to_bytes()).digest()
        expected_kdf = KdfProfile.from_keyfile(keyfile)
        if self.keyfile_id != expected_id or self.kdf != expected_kdf:
            raise VaultFormatError()

    def to_dict(self) -> dict[str, Any]:
        """Return the strict JSON object representation."""
        return {
            "format": self.format,
            "envelope_version": self.envelope_version,
            "cipher": self.cipher,
            "vault_id": self.vault_id.hex(),
            "generation": self.generation,
            "keyfile_id": self.keyfile_id.hex(),
            "kdf": {
                "id": self.kdf.id,
                "version": self.kdf.version,
                "time_cost": self.kdf.time_cost,
                "memory_cost": self.kdf.memory_cost,
                "parallelism": self.kdf.parallelism,
            },
            "nonce": self.nonce.hex(),
            "ciphertext": json_strict.encode_standard_base64(self.ciphertext),
            "tag": self.tag.hex(),
        }

    def serialize(self) -> bytes:
        """Serialize canonically, enforcing the 24 MiB file limit."""
        encoded = json_strict.serialize_strict(self.to_dict())
        if len(encoded) > VAULT_MAX_FILE_BYTES:
            raise VaultFormatError()
        return encoded


def _parse_kdf(value: Any) -> KdfProfile:
    """Parse the exact KDF object."""
    obj = json_strict.require_object(value, where="kdf")
    json_strict.require_exact_keys(obj, _KDF_FIELDS, where="kdf")
    return KdfProfile(
        id=json_strict.require_int(obj["id"], where="kdf.id"),
        version=json_strict.require_int(obj["version"], where="kdf.version"),
        time_cost=json_strict.require_int(obj["time_cost"], where="kdf.time_cost"),
        memory_cost=json_strict.require_int(
            obj["memory_cost"], where="kdf.memory_cost"
        ),
        parallelism=json_strict.require_int(
            obj["parallelism"], where="kdf.parallelism"
        ),
    )


def parse_vault_envelope(
    data: bytes | str,
    *,
    keyfile: Keyfile | None = None,
) -> VaultEnvelope:
    """Parse and validate a strict vault envelope.

    Structural failures raise :class:`VaultFormatError`; an unknown envelope version
    raises :class:`UnsupportedVersionError`. No decryption occurs here.
    """
    try:
        raw = json_strict.parse_strict(data, max_bytes=VAULT_MAX_FILE_BYTES)
        obj = json_strict.require_object(raw, where="vault envelope")
        json_strict.require_exact_keys(obj, _VAULT_FIELDS, where="vault envelope")
        format_value = json_strict.require_str(obj["format"], where="format")
        if format_value != VAULT_FORMAT:
            raise VaultFormatError()
        version = json_strict.require_int(obj["envelope_version"], where="envelope_version")
        if version != VAULT_ENVELOPE_VERSION:
            raise UnsupportedVersionError(
                code=CODE_UNSUPPORTED_VAULT_VERSION,
                message="This vault version is not supported by this release.",
            )
        cipher = json_strict.require_str(obj["cipher"], where="cipher")
        if cipher != VAULT_CIPHER:
            raise VaultFormatError()
        envelope = VaultEnvelope(
            format=format_value,
            envelope_version=version,
            cipher=cipher,
            vault_id=json_strict.decode_lower_hex(
                obj["vault_id"], byte_length=16, where="vault_id"
            ),
            generation=json_strict.require_int(obj["generation"], where="generation"),
            keyfile_id=json_strict.decode_lower_hex(
                obj["keyfile_id"], byte_length=32, where="keyfile_id"
            ),
            kdf=_parse_kdf(obj["kdf"]),
            nonce=json_strict.decode_lower_hex(
                obj["nonce"], byte_length=12, where="nonce"
            ),
            ciphertext=json_strict.decode_standard_base64(
                obj["ciphertext"], where="ciphertext"
            ),
            tag=json_strict.decode_lower_hex(obj["tag"], byte_length=16, where="tag"),
        )
        if keyfile is not None:
            envelope.validate_against_keyfile(keyfile)
        if len(envelope.serialize()) > VAULT_MAX_FILE_BYTES:
            raise VaultFormatError()
        return envelope
    except UnsupportedVersionError:
        raise
    except VaultFormatError:
        raise
    except (json_strict.StrictJSONError, MasterKeyError, ValueError, TypeError) as exc:
        raise VaultFormatError() from exc
