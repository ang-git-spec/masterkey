"""Strict ``backup-format-v1`` envelope parsing, validation, and serialization."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from masterkey.constants import (
    BACKUP_AAD_SIZE,
    BACKUP_CIPHER,
    BACKUP_ENVELOPE_VERSION,
    BACKUP_FORMAT,
    BACKUP_MAX_FILE_BYTES,
    GENERATION_MIN,
    MAX_GENERATION,
)
from masterkey.errors import (
    CODE_UNSUPPORTED_BACKUP_VERSION,
    BackupFormatError,
    MasterKeyError,
    UnsupportedVersionError,
)
from masterkey.keyfile.format import Keyfile
from masterkey.vault import json_strict
from masterkey.vault.aad import build_backup_aad
from masterkey.vault.envelope import KdfProfile

_BACKUP_FIELDS = (
    "format",
    "envelope_version",
    "cipher",
    "backup_id",
    "created_unix",
    "source",
    "keyfile_id",
    "kdf",
    "nonce",
    "ciphertext",
    "tag",
)
_SOURCE_FIELDS = ("vault_id", "generation")
_KDF_FIELDS = ("id", "version", "time_cost", "memory_cost", "parallelism")


@dataclass(frozen=True)
class BackupSource:
    """Source vault identity and generation recorded by a backup."""

    vault_id: bytes
    generation: int

    def __post_init__(self) -> None:
        """Validate source identity and generation."""
        if not isinstance(self.vault_id, bytes) or len(self.vault_id) != 16:
            raise BackupFormatError()
        if (
            not isinstance(self.generation, int)
            or isinstance(self.generation, bool)
            or not (GENERATION_MIN <= self.generation <= MAX_GENERATION)
        ):
            raise BackupFormatError()

    @property
    def vault_id_hex(self) -> str:
        """Return the lowercase hexadecimal vault identifier."""
        return self.vault_id.hex()


@dataclass(frozen=True)
class BackupEnvelope:
    """A validated backup envelope value."""

    format: str
    envelope_version: int
    cipher: str
    backup_id: bytes
    created_unix: int
    source: BackupSource
    keyfile_id: bytes
    kdf: KdfProfile
    nonce: bytes
    ciphertext: bytes
    tag: bytes

    def __post_init__(self) -> None:
        """Validate every backup envelope field."""
        if self.format != BACKUP_FORMAT:
            raise BackupFormatError()
        if not isinstance(self.envelope_version, int) or isinstance(
            self.envelope_version, bool
        ):
            raise BackupFormatError()
        if self.envelope_version != BACKUP_ENVELOPE_VERSION:
            raise UnsupportedVersionError(code=CODE_UNSUPPORTED_BACKUP_VERSION)
        if self.cipher != BACKUP_CIPHER:
            raise BackupFormatError()
        if not isinstance(self.backup_id, bytes) or len(self.backup_id) != 16:
            raise BackupFormatError()
        if (
            not isinstance(self.created_unix, int)
            or isinstance(self.created_unix, bool)
            or not (0 <= self.created_unix < 2**64)
        ):
            raise BackupFormatError()
        if not isinstance(self.source, BackupSource):
            raise BackupFormatError()
        if not isinstance(self.keyfile_id, bytes) or len(self.keyfile_id) != 32:
            raise BackupFormatError()
        if not isinstance(self.kdf, KdfProfile):
            raise BackupFormatError()
        if not isinstance(self.nonce, bytes) or len(self.nonce) != 12:
            raise BackupFormatError()
        if not isinstance(self.ciphertext, bytes):
            raise BackupFormatError()
        if not isinstance(self.tag, bytes) or len(self.tag) != 16:
            raise BackupFormatError()

    @property
    def backup_id_hex(self) -> str:
        """Return the lowercase hexadecimal backup identifier."""
        return self.backup_id.hex()

    def associated_data(self) -> bytes:
        """Build and length-check the 116-byte associated data."""
        aad = build_backup_aad(
            self.envelope_version,
            self.backup_id,
            self.created_unix,
            self.source.vault_id,
            self.source.generation,
            self.keyfile_id,
            self.kdf.id,
            self.kdf.version,
            self.kdf.time_cost,
            self.kdf.memory_cost,
            self.kdf.parallelism,
        )
        if len(aad) != BACKUP_AAD_SIZE:
            raise BackupFormatError()
        return aad

    def validate_against_keyfile(self, keyfile: Keyfile) -> None:
        """Require the backup keyfile identity and KDF to equal the loaded keyfile."""
        if not isinstance(keyfile, Keyfile):
            raise TypeError("keyfile must be a Keyfile")
        expected_id = hashlib.sha256(keyfile.to_bytes()).digest()
        expected_kdf = KdfProfile.from_keyfile(keyfile)
        if self.keyfile_id != expected_id or self.kdf != expected_kdf:
            raise BackupFormatError()

    def to_dict(self) -> dict[str, Any]:
        """Return the strict JSON object representation."""
        return {
            "format": self.format,
            "envelope_version": self.envelope_version,
            "cipher": self.cipher,
            "backup_id": self.backup_id.hex(),
            "created_unix": self.created_unix,
            "source": {
                "vault_id": self.source.vault_id.hex(),
                "generation": self.source.generation,
            },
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
        if len(encoded) > BACKUP_MAX_FILE_BYTES:
            raise BackupFormatError()
        return encoded


def _parse_source(value: Any) -> BackupSource:
    """Parse the exact source object."""
    obj = json_strict.require_object(value, where="source")
    json_strict.require_exact_keys(obj, _SOURCE_FIELDS, where="source")
    return BackupSource(
        vault_id=json_strict.decode_lower_hex(
            obj["vault_id"], byte_length=16, where="source.vault_id"
        ),
        generation=json_strict.require_int(
            obj["generation"], where="source.generation"
        ),
    )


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


def parse_backup_envelope(
    data: bytes | str,
    *,
    keyfile: Keyfile | None = None,
) -> BackupEnvelope:
    """Parse and validate a strict backup envelope; no decryption occurs here."""
    try:
        raw = json_strict.parse_strict(data, max_bytes=BACKUP_MAX_FILE_BYTES)
        obj = json_strict.require_object(raw, where="backup envelope")
        json_strict.require_exact_keys(obj, _BACKUP_FIELDS, where="backup envelope")
        format_value = json_strict.require_str(obj["format"], where="format")
        if format_value != BACKUP_FORMAT:
            raise BackupFormatError()
        version = json_strict.require_int(obj["envelope_version"], where="envelope_version")
        if version != BACKUP_ENVELOPE_VERSION:
            raise UnsupportedVersionError(
                code=CODE_UNSUPPORTED_BACKUP_VERSION,
                message="This backup version is not supported by this release.",
            )
        cipher = json_strict.require_str(obj["cipher"], where="cipher")
        if cipher != BACKUP_CIPHER:
            raise BackupFormatError()
        envelope = BackupEnvelope(
            format=format_value,
            envelope_version=version,
            cipher=cipher,
            backup_id=json_strict.decode_lower_hex(
                obj["backup_id"], byte_length=16, where="backup_id"
            ),
            created_unix=json_strict.require_int(
                obj["created_unix"], where="created_unix"
            ),
            source=_parse_source(obj["source"]),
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
        if len(envelope.serialize()) > BACKUP_MAX_FILE_BYTES:
            raise BackupFormatError()
        return envelope
    except UnsupportedVersionError:
        raise
    except BackupFormatError:
        raise
    except (json_strict.StrictJSONError, MasterKeyError, ValueError, TypeError) as exc:
        raise BackupFormatError() from exc
