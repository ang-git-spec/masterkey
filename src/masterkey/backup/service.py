"""Encrypted backup creation, verification, and restore.

Backups contain the exact vault content object encrypted under the independent
``K_backup`` key. Verification never modifies the live vault or marker. Restore replaces
content, preserves a pre-restore copy, and advances generation beyond both source and
current generations.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from masterkey.backup.envelope import BackupEnvelope, BackupSource, parse_backup_envelope
from masterkey.constants import (
    AEAD_NONCE_SIZE,
    AEAD_TAG_SIZE,
    BACKUP_CIPHER,
    BACKUP_ENVELOPE_VERSION,
    BACKUP_FORMAT,
    BACKUP_MAX_FILE_BYTES,
    GENERATION_MIN,
    MAX_BACKUP_COUNTER,
    MAX_GENERATION,
)
from masterkey.errors import (
    CODE_BACKUP_LIMIT,
    BackupContentError,
    BackupFormatError,
    ConfirmationRequiredError,
    MasterKeyError,
    StorageError,
    UnsupportedVersionError,
    VaultContentError,
)
from masterkey.keyfile.format import Keyfile
from masterkey.secrets import Passphrase
from masterkey.vault.content import (
    VaultContent,
    format_timestamp,
    parse_content,
    serialize_content,
)
from masterkey.vault.crypto import (
    decrypt_backup_content,
    derive_backup_key,
    encrypt_backup_content,
)
from masterkey.vault.envelope import KdfProfile
from masterkey.vault.service import VaultSession
from masterkey.vault.storage import (
    atomic_write_backup,
    ensure_private_directory,
    read_bounded,
)


@dataclass(frozen=True)
class BackupInfo:
    """Non-secret result of a successful backup creation or verification."""

    backup_id: str
    path: Path
    created_unix: int
    source_vault_id: str
    source_generation: int

    def __post_init__(self) -> None:
        """Validate the reported metadata."""
        if (
            not isinstance(self.backup_id, str)
            or len(self.backup_id) != 32
            or any(char not in "0123456789abcdef" for char in self.backup_id)
        ):
            raise ValueError("backup_id must be 32 lowercase hexadecimal characters")
        if not isinstance(self.path, Path):
            raise ValueError("path must be a Path")
        if (
            not isinstance(self.created_unix, int)
            or isinstance(self.created_unix, bool)
            or self.created_unix < 0
        ):
            raise ValueError("created_unix must be a non-negative integer")
        if (
            not isinstance(self.source_vault_id, str)
            or len(self.source_vault_id) != 32
            or any(char not in "0123456789abcdef" for char in self.source_vault_id)
        ):
            raise ValueError("source_vault_id must be 32 lowercase hexadecimal characters")
        if (
            not isinstance(self.source_generation, int)
            or isinstance(self.source_generation, bool)
            or not (GENERATION_MIN <= self.source_generation <= MAX_GENERATION)
        ):
            raise ValueError("source_generation is out of range")


def _unix_seconds(now: datetime | None) -> int:
    """Return a non-negative Unix timestamp for backup metadata."""
    moment = now if now is not None else datetime.now(UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    value = int(moment.timestamp())
    if value < 0 or value >= 2**64:
        raise BackupFormatError()
    return value


def _build_backup_envelope(
    content: VaultContent,
    keyfile: Keyfile,
    key: bytes,
    *,
    backup_id: bytes,
    created_unix: int,
    source_generation: int,
) -> BackupEnvelope:
    """Serialize content and encrypt one backup envelope."""
    import hashlib

    kdf = KdfProfile.from_keyfile(keyfile)
    keyfile_id = hashlib.sha256(keyfile.to_bytes()).digest()
    plaintext = serialize_content(content)
    temporary = BackupEnvelope(
        format=BACKUP_FORMAT,
        envelope_version=BACKUP_ENVELOPE_VERSION,
        cipher=BACKUP_CIPHER,
        backup_id=backup_id,
        created_unix=created_unix,
        source=BackupSource(
            vault_id=bytes.fromhex(content.vault_id),
            generation=source_generation,
        ),
        keyfile_id=keyfile_id,
        kdf=kdf,
        nonce=b"\x00" * AEAD_NONCE_SIZE,
        ciphertext=b"",
        tag=b"\x00" * AEAD_TAG_SIZE,
    )
    aad = temporary.associated_data()
    nonce, ciphertext, tag = encrypt_backup_content(key, plaintext, aad)
    return BackupEnvelope(
        format=BACKUP_FORMAT,
        envelope_version=BACKUP_ENVELOPE_VERSION,
        cipher=BACKUP_CIPHER,
        backup_id=backup_id,
        created_unix=created_unix,
        source=temporary.source,
        keyfile_id=keyfile_id,
        kdf=kdf,
        nonce=nonce,
        ciphertext=ciphertext,
        tag=tag,
    )


def _decrypt_backup(
    data: bytes | str,
    keyfile: Keyfile,
    passphrase: Passphrase,
    *,
    path: Path,
) -> tuple[BackupEnvelope, VaultContent]:
    """Parse, authenticate, decrypt, and validate a backup without applying it."""
    envelope = parse_backup_envelope(data, keyfile=keyfile)
    key = derive_backup_key(keyfile, passphrase)
    plaintext = decrypt_backup_content(
        key,
        envelope.associated_data(),
        envelope.nonce,
        envelope.ciphertext,
        envelope.tag,
    )
    try:
        content = parse_content(
            plaintext,
            expected_vault_id=envelope.source.vault_id_hex,
            expected_generation=envelope.source.generation,
        )
    except UnsupportedVersionError:
        raise
    except (VaultContentError, MasterKeyError, ValueError, TypeError) as exc:
        raise BackupContentError() from exc
    if (
        content.vault_id != envelope.source.vault_id_hex
        or content.generation != envelope.source.generation
    ):
        raise BackupContentError()
    if len(envelope.serialize()) > BACKUP_MAX_FILE_BYTES:
        raise BackupFormatError()
    _ = path
    return envelope, content


def create_backup(
    session: VaultSession,
    *,
    now: datetime | None = None,
    destination: Path | str | None = None,
) -> BackupInfo:
    """Create, persist the counter for, re-read, and validate one backup.

    Parameters:
        session: The unlocked vault session.
        now: Optional creation timestamp.
        destination: Optional explicit backup file path. When omitted the default
            ``<data_dir>/backups/<backup_id>.mkbackup`` location is used. An explicit
            destination must name a file inside an existing directory; a directory is
            rejected. The file is always written atomically with mode ``0600`` and
            re-read and authenticated before success is reported.
    """
    if not isinstance(session, VaultSession):
        raise TypeError("session must be a VaultSession")
    current = session._content_value()
    if current.backup_counter >= MAX_BACKUP_COUNTER:
        raise BackupContentError(
            code=CODE_BACKUP_LIMIT,
            message="The backup counter has reached its limit.",
        )
    content = session._persist_ordinary(
        backup_counter=current.backup_counter + 1,
        now=now,
    )
    keyfile = session._keyfile_value()
    passphrase = session._passphrase_value()
    key = derive_backup_key(keyfile, passphrase)
    created_unix = _unix_seconds(now)
    backup_id = secrets.token_bytes(16)
    envelope = _build_backup_envelope(
        content,
        keyfile,
        key,
        backup_id=backup_id,
        created_unix=created_unix,
        source_generation=content.generation,
    )
    if destination is None:
        path = session.paths.backup_dir / f"{backup_id.hex()}.mkbackup"
        ensure_private_directory(session.paths.backup_dir)
    else:
        path = Path(destination)
        if path.exists() and path.is_dir():
            raise StorageError(message="Destination is a directory.")
        if not path.parent.is_dir():
            raise StorageError(message="The backup folder does not exist.")
    atomic_write_backup(path, envelope.serialize())
    data = read_bounded(path, BACKUP_MAX_FILE_BYTES, error_type=BackupFormatError)
    verified_envelope, _ = _decrypt_backup(data, keyfile, passphrase, path=path)
    return BackupInfo(
        backup_id=verified_envelope.backup_id_hex,
        path=path,
        created_unix=verified_envelope.created_unix,
        source_vault_id=verified_envelope.source.vault_id_hex,
        source_generation=verified_envelope.source.generation,
    )


def verify_backup(
    backup_path: Path | str,
    keyfile: Keyfile,
    passphrase: Passphrase,
) -> BackupInfo:
    """Verify a backup without applying it or modifying the live vault or marker."""
    if not isinstance(backup_path, Path):
        backup_path = Path(backup_path)
    data = read_bounded(
        backup_path,
        BACKUP_MAX_FILE_BYTES,
        error_type=BackupFormatError,
    )
    envelope, _ = _decrypt_backup(data, keyfile, passphrase, path=backup_path)
    return BackupInfo(
        backup_id=envelope.backup_id_hex,
        path=backup_path,
        created_unix=envelope.created_unix,
        source_vault_id=envelope.source.vault_id_hex,
        source_generation=envelope.source.generation,
    )


def restore_backup(
    session: VaultSession,
    backup_path: Path | str,
    *,
    confirmed: bool = False,
    now: datetime | None = None,
) -> VaultContent:
    """Restore backup content after explicit confirmation, preserving current state."""
    if not isinstance(session, VaultSession):
        raise TypeError("session must be a VaultSession")
    if not confirmed:
        raise ConfirmationRequiredError()
    if not isinstance(backup_path, Path):
        backup_path = Path(backup_path)
    current = session._content_value()
    keyfile = session._keyfile_value()
    passphrase = session._passphrase_value()
    data = read_bounded(
        backup_path,
        BACKUP_MAX_FILE_BYTES,
        error_type=BackupFormatError,
    )
    _, restored = _decrypt_backup(data, keyfile, passphrase, path=backup_path)
    if max(current.generation, restored.generation) >= MAX_GENERATION:
        raise BackupContentError(
            code=CODE_BACKUP_LIMIT,
            message="The restored generation would exceed the supported limit.",
        )
    generation = max(current.generation, restored.generation) + 1
    timestamp = format_timestamp(now)
    if timestamp < current.updated_at:
        raise VaultContentError()
    candidate = VaultContent(
        content_version=restored.content_version,
        vault_id=current.vault_id,
        generation=generation,
        backup_counter=max(current.backup_counter, restored.backup_counter),
        created_at=current.created_at,
        updated_at=timestamp,
        profiles=restored.profiles,
        preferences=restored.preferences,
    )
    return session._persist_restore(candidate, now=now)
