"""Backup/keyfile service adapter for the GUI."""

from __future__ import annotations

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


def create(session: VaultSession) -> BackupInfo:
    """Create an encrypted backup using the session's configured backup location."""
    return create_backup(session)


def verify(path: Path, keyfile: Keyfile, passphrase: Passphrase) -> BackupInfo:
    return verify_backup(Path(path), keyfile, passphrase)


def restore(session: VaultSession, path: Path, *, confirmed: bool = False) -> object:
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
        try:
            os.chmod(destination, 0o600)
        except OSError:
            pass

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
            try:
                os.close(fd)
            except OSError:
                pass


def import_keyfile(path: Path) -> Keyfile:
    return load_keyfile(Path(path))
