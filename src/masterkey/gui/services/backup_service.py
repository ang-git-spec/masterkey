"""Backup/keyfile service adapter for the GUI."""

from __future__ import annotations

import contextlib
import os
import secrets
from pathlib import Path

from masterkey.backup.service import BackupInfo, create_backup, restore_backup, verify_backup
from masterkey.constants import KEYFILE_SIZE
from masterkey.errors import KeyfileFormatError, MasterKeyError, StorageError
from masterkey.keyfile.format import Keyfile, parse_keyfile
from masterkey.keyfile.service import load_keyfile, verify_integrity
from masterkey.secrets import Passphrase
from masterkey.vault.service import VaultSession


def create(session: VaultSession, destination: Path | str | None = None) -> BackupInfo:
    """Create an encrypted backup, optionally at an explicit destination.

    Parameters:
        session: The unlocked vault session.
        destination: Optional backup file path. When omitted the session's default
            backup directory is used.

    Returns:
        Metadata for the created and verified backup.
    """
    if destination is None:
        return create_backup(session)
    return create_backup(session, destination=Path(destination))


def verify(path: Path, keyfile: Keyfile, passphrase: Passphrase) -> BackupInfo:
    """Verify a backup without applying it.

    Parameters:
        path: Path to the backup file.
        keyfile: The keyfile used to derive the backup key.
        passphrase: The master passphrase.

    Returns:
        Metadata for the verified backup.
    """
    return verify_backup(Path(path), keyfile, passphrase)


def restore(session: VaultSession, path: Path, *, confirmed: bool = False) -> object:
    """Restore a backup into the session after confirmation.

    Parameters:
        session: The unlocked vault session.
        path: Path to the backup file.
        confirmed: Explicit user confirmation for the destructive restore.

    Returns:
        The restored vault content.
    """
    return restore_backup(session, Path(path), confirmed=confirmed)


def export_keyfile_bytes(keyfile: Keyfile, destination: Path) -> None:
    """Export exact keyfile bytes atomically and verify integrity before success."""
    if not isinstance(keyfile, Keyfile):
        raise TypeError("keyfile must be a Keyfile")
    destination = Path(destination)
    if destination.exists() and destination.is_dir():
        raise StorageError(code="storage.error", message="Destination is a directory.")

    data = keyfile.to_bytes()
    # Verify in-memory source before writing.
    parsed = parse_keyfile(data)
    verify_integrity(parsed)
    if len(data) != KEYFILE_SIZE:
        raise KeyfileFormatError()

    parent = destination.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise StorageError(code="storage.error", message="Could not export keyfile.") from exc
    tmp_name = f".{destination.name}.tmp-{secrets.token_hex(8)}"
    tmp_path = parent / tmp_name
    fd = -1
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, destination)
        try:
            dir_fd = os.open(parent, os.O_RDONLY)
        except OSError:
            dir_fd = -1
        if dir_fd != -1:
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        # Best effort: the file is already written with mode 0600 from creation.
        with contextlib.suppress(OSError):
            os.chmod(destination, 0o600)

        # Verify written file before reporting success.
        written = destination.read_bytes()
        if len(written) != KEYFILE_SIZE:
            raise KeyfileFormatError()
        verify_integrity(parse_keyfile(written))
    except MasterKeyError:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise
    except OSError as exc:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise StorageError(code="storage.error", message="Could not export keyfile.") from exc
    finally:
        if fd != -1:
            # Best effort: closing the descriptor must not mask an in-flight error.
            with contextlib.suppress(OSError):
                os.close(fd)


def import_keyfile(path: Path) -> Keyfile:
    """Load and integrity-check a keyfile from disk."""
    return load_keyfile(Path(path))


def export_session_keyfile(session: VaultSession, destination: Path | str) -> Path:
    """Export the active session keyfile to ``destination``.

    The keyfile is obtained through the same internal session seam used by the core
    backup operations. No key material is copied into persistent GUI state.

    Parameters:
        session: The unlocked vault session.
        destination: Destination file path.

    Returns:
        The destination path.
    """
    if not isinstance(session, VaultSession):
        raise TypeError("session must be a VaultSession")
    path = Path(destination)
    export_keyfile_bytes(session._keyfile_value(), path)
    return path


def verify_session(session: VaultSession, path: Path | str) -> BackupInfo:
    """Verify a backup using the active session's keyfile and passphrase.

    Verification never applies the backup or modifies the live vault or marker.

    Parameters:
        session: The unlocked vault session.
        path: Path to the backup file.

    Returns:
        Metadata for the verified backup.
    """
    if not isinstance(session, VaultSession):
        raise TypeError("session must be a VaultSession")
    return verify_backup(Path(path), session._keyfile_value(), session._passphrase_value())
