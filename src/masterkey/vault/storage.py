"""Local vault storage: XDG paths, permissions, locking, atomic writes, recovery.

All writes use a same-directory temporary file, file ``fsync``, atomic rename, and a
directory ``fsync``. The previous vault is retained as ``vault.mkvault.bak`` and is
never removed automatically.
"""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from masterkey.constants import (
    BACKUP_DIRECTORY_NAME,
    BACKUP_TEMP_PREFIX,
    MASTERKEY_DIRECTORY_NAME,
    TEMP_SUFFIX_HEX_DIGITS,
    VAULT_FILE_NAME,
    VAULT_LOCK_NAME,
    VAULT_MARKER_NAME,
    VAULT_MAX_FILE_BYTES,
    VAULT_PRE_MIGRATION_TEMPLATE,
    VAULT_PRE_RESTORE_NAME,
    VAULT_PRIOR_COPY_NAME,
    VAULT_TEMP_PREFIX,
)
from masterkey.errors import CODE_VAULT_IN_USE, MasterKeyError, StorageError

_TEMP_RE = re.compile(rf"^\.(?:vault|mkbackup)\.tmp\.[0-9a-f]{{{TEMP_SUFFIX_HEX_DIGITS}}}$")
_FILE_MODE: Final[int] = 0o600
_DIRECTORY_MODE: Final[int] = 0o700


def _xdg_base(environment_name: str, fallback: tuple[str, ...]) -> Path:
    """Resolve one XDG base directory with the documented fallback."""
    raw = os.environ.get(environment_name)
    if raw:
        return Path(raw).expanduser()
    return Path.home().joinpath(*fallback)


@dataclass(frozen=True)
class VaultPaths:
    """Resolved local storage locations for the vault and its recovery artifacts."""

    vault_path: Path
    prior_copy_path: Path
    backup_dir: Path
    marker_path: Path
    lock_path: Path
    pre_restore_path: Path
    pre_migration_template: str

    @classmethod
    def from_environment(
        cls,
        *,
        data_home: Path | None = None,
        state_home: Path | None = None,
    ) -> VaultPaths:
        """Resolve paths from XDG roots or the documented home-directory fallbacks."""
        data_base = (
            Path(data_home)
            if data_home is not None
            else _xdg_base("XDG_DATA_HOME", (".local", "share"))
        )
        state_base = (
            Path(state_home)
            if state_home is not None
            else _xdg_base("XDG_STATE_HOME", (".local", "state"))
        )
        data_root = data_base / MASTERKEY_DIRECTORY_NAME
        state_root = state_base / MASTERKEY_DIRECTORY_NAME
        vault_path = data_root / VAULT_FILE_NAME
        return cls(
            vault_path=vault_path,
            prior_copy_path=vault_path.with_name(VAULT_PRIOR_COPY_NAME),
            backup_dir=data_root / BACKUP_DIRECTORY_NAME,
            marker_path=state_root / VAULT_MARKER_NAME,
            lock_path=vault_path.with_name(VAULT_LOCK_NAME),
            pre_restore_path=vault_path.with_name(VAULT_PRE_RESTORE_NAME),
            pre_migration_template=str(vault_path.with_name(VAULT_PRE_MIGRATION_TEMPLATE)),
        )


def ensure_private_directory(path: Path) -> None:
    """Create ``path`` and missing parents with mode ``0700`` when newly created."""
    try:
        if path.is_dir():
            return
        missing: list[Path] = []
        current = path
        while not current.exists():
            missing.append(current)
            if current.parent == current:
                break
            current = current.parent
        path.mkdir(mode=_DIRECTORY_MODE, parents=True, exist_ok=True)
        for created in missing:
            try:
                os.chmod(created, _DIRECTORY_MODE)
            except FileNotFoundError:
                continue
    except OSError as exc:
        raise StorageError() from exc


def ensure_vault_directories(paths: VaultPaths) -> None:
    """Create the vault, backup, and marker directories."""
    ensure_private_directory(paths.vault_path.parent)
    ensure_private_directory(paths.backup_dir)
    ensure_private_directory(paths.marker_path.parent)


def _lock_file_descriptor(paths: VaultPaths) -> int:
    """Open the lock file with mode ``0600``."""
    try:
        return os.open(
            paths.lock_path,
            os.O_RDWR | os.O_CREAT | os.O_CLOEXEC,
            _FILE_MODE,
        )
    except OSError as exc:
        raise StorageError() from exc


@contextlib.contextmanager
def acquire_vault_lock(paths: VaultPaths) -> Iterator[None]:
    """Hold an exclusive non-blocking advisory lock for one write cycle."""
    if not isinstance(paths, VaultPaths):
        raise TypeError("paths must be VaultPaths")
    ensure_vault_directories(paths)
    descriptor = _lock_file_descriptor(paths)
    try:
        try:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise StorageError(
                code=CODE_VAULT_IN_USE,
                message="The vault is in use.",
            ) from exc
        except OSError as exc:
            raise StorageError() from exc
        yield
    finally:
        try:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            os.close(descriptor)


def _fsync_directory(directory: Path) -> None:
    """Synchronize a directory entry change."""
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _random_temp_name(directory: Path, prefix: str) -> Path:
    """Return a same-directory temporary path with 16 lowercase hex characters."""
    return directory / (prefix + secrets.token_hex(TEMP_SUFFIX_HEX_DIGITS // 2))


def _write_temporary(path: Path, data: bytes) -> None:
    """Exclusively create, write, flush, and fsync one private temporary file."""
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC,
        _FILE_MODE,
    )
    try:
        os.fchmod(descriptor, _FILE_MODE)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            if written <= 0:  # pragma: no cover - defensive
                raise OSError("short write")
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _write_vault_locked(paths: VaultPaths, data: bytes) -> None:
    """Perform the approved atomic vault replacement while the lock is held."""
    directory = paths.vault_path.parent
    temporary: Path | None = None
    try:
        temporary = _random_temp_name(directory, VAULT_TEMP_PREFIX)
        _write_temporary(temporary, data)
        if paths.vault_path.exists():
            os.replace(paths.vault_path, paths.prior_copy_path)
            _fsync_directory(directory)
        os.replace(temporary, paths.vault_path)
        temporary = None
        _fsync_directory(directory)
    except OSError as exc:
        raise StorageError() from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def atomic_write_vault(paths: VaultPaths, data: bytes) -> None:
    """Atomically replace the vault. Caller must hold the exclusive advisory lock.

    This function performs the low-level vault write (temp file + rename sequence)
    but does NOT acquire or release the advisory lock. The caller is responsible for
    holding the exclusive lock for the full read-modify-write cycle per FR-026.
    """
    if not isinstance(paths, VaultPaths):
        raise TypeError("paths must be VaultPaths")
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    _write_vault_locked(paths, data)


def atomic_write_file(path: Path | str, data: bytes) -> None:
    """Atomically write a private file in an existing private directory."""
    if not isinstance(path, Path):
        path = Path(path)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    directory = path.parent
    if not directory.is_dir():
        raise StorageError()
    temporary: Path | None = None
    try:
        temporary = _random_temp_name(directory, ".tmp.")
        _write_temporary(temporary, data)
        os.replace(temporary, path)
        temporary = None
        _fsync_directory(directory)
    except OSError as exc:
        raise StorageError() from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def atomic_write_backup(path: Path | str, data: bytes) -> None:
    """Atomically write a backup file with mode ``0600``."""
    if not isinstance(path, Path):
        path = Path(path)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    ensure_private_directory(path.parent)
    directory = path.parent
    temporary: Path | None = None
    try:
        temporary = _random_temp_name(directory, BACKUP_TEMP_PREFIX)
        _write_temporary(temporary, data)
        os.replace(temporary, path)
        temporary = None
        _fsync_directory(directory)
    except OSError as exc:
        raise StorageError() from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass


def read_bounded(
    path: Path | str,
    max_bytes: int,
    *,
    error_type: type[MasterKeyError] = StorageError,
) -> bytes:
    """Read a file while rejecting an oversized artifact before decryption."""
    if not isinstance(path, Path):
        path = Path(path)
    try:
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise StorageError() from exc
    if len(data) > max_bytes:
        raise error_type()
    return data


def preserve_pre_restore(paths: VaultPaths) -> None:
    """Copy the current vault to ``vault.mkvault.pre-restore`` with mode ``0600``."""
    if not paths.vault_path.is_file():
        raise StorageError()
    data = read_bounded(paths.vault_path, VAULT_MAX_FILE_BYTES)
    atomic_write_file(paths.pre_restore_path, data)


def retain_pre_migration(paths: VaultPaths, version: int) -> Path:
    """Copy the current vault to the pre-migration path for ``version``."""
    if not isinstance(version, int) or isinstance(version, bool) or version < 0:
        raise ValueError("version must be a non-negative integer")
    if not paths.vault_path.is_file():
        raise StorageError()
    destination = Path(paths.pre_migration_template.format(N=version))
    data = read_bounded(paths.vault_path, VAULT_MAX_FILE_BYTES)
    atomic_write_file(destination, data)
    return destination


def cleanup_temporary_files(paths: VaultPaths) -> list[Path]:
    """Remove only documented temporary names; never touch vault or recovery copies."""
    removed: list[Path] = []
    directories: tuple[Path, ...] = (paths.vault_path.parent, paths.backup_dir)
    for directory in directories:
        if not directory.is_dir():
            continue
        try:
            entries = list(directory.iterdir())
        except OSError as exc:
            raise StorageError() from exc
        for entry in entries:
            if entry.is_file() and _TEMP_RE.fullmatch(entry.name):
                try:
                    entry.unlink()
                except OSError as exc:
                    raise StorageError() from exc
                removed.append(entry)
    return removed


def recovery_candidates(paths: VaultPaths) -> tuple[Path, ...]:
    """Return existing recovery copies that a caller may offer to restore."""
    candidates: list[Path] = []
    for candidate in (paths.pre_restore_path, paths.prior_copy_path):
        if candidate.is_file():
            candidates.append(candidate)
    return tuple(candidates)


def permission_warnings(paths: VaultPaths) -> tuple[Path, ...]:
    """Return existing created artifacts whose permissions are broader than approved."""
    candidates: tuple[Path, ...] = (
        paths.vault_path,
        paths.prior_copy_path,
        paths.backup_dir,
        paths.marker_path,
        paths.lock_path,
        paths.pre_restore_path,
    )
    warnings: list[Path] = []
    for candidate in candidates:
        try:
            mode = stat.S_IMODE(candidate.stat().st_mode)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise StorageError() from exc
        maximum = _DIRECTORY_MODE if candidate.is_dir() else _FILE_MODE
        if (
            mode & 0o077
            or (candidate.is_file() and mode != _FILE_MODE)
            or (candidate.is_dir() and mode != maximum)
        ):
            warnings.append(candidate)
    return tuple(warnings)


def fix_permissions(path: Path | str) -> None:
    """Explicitly tighten a user-approved existing artifact."""
    if not isinstance(path, Path):
        path = Path(path)
    mode = _DIRECTORY_MODE if path.is_dir() else _FILE_MODE
    try:
        os.chmod(path, mode)
    except OSError as exc:
        raise StorageError() from exc
