"""Extra error-path coverage for local vault storage helpers.

The tests only simulate I/O failures with monkeypatches; no storage rule or security
invariant is changed.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from masterkey.errors import StorageError
from masterkey.vault import storage as storage_module
from masterkey.vault.storage import (
    VaultPaths,
    acquire_vault_lock,
    atomic_write_backup,
    atomic_write_file,
    atomic_write_vault,
    cleanup_temporary_files,
    ensure_private_directory,
    ensure_vault_directories,
    fix_permissions,
    permission_warnings,
    read_bounded,
)


def _paths(root: Path) -> VaultPaths:
    return VaultPaths.from_environment(data_home=root / "data", state_home=root / "state")


class _SelfParent:
    """Minimal path-like object whose parent is itself and which cannot be created."""

    def is_dir(self) -> bool:
        return False

    def exists(self) -> bool:
        return False

    @property
    def parent(self) -> _SelfParent:
        return self

    def mkdir(self, *, mode: int = 0o700, parents: bool = True, exist_ok: bool = True) -> None:
        raise OSError("cannot create")


def test_ensure_private_directory_root_break_and_chmod_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(StorageError):
        ensure_private_directory(_SelfParent())  # type: ignore[arg-type]

    monkeypatch.setattr(storage_module.os, "chmod", lambda *_a, **_k: (_ for _ in ()).throw(FileNotFoundError()))
    ensure_private_directory(tmp_path / "created" / "nested")


def test_lock_open_failure_and_flock_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)

    monkeypatch.setattr(
        storage_module.os, "open", lambda *_a, **_k: (_ for _ in ()).throw(OSError("no"))
    )
    with pytest.raises(StorageError):
        with acquire_vault_lock(paths):
            pass
    monkeypatch.undo()

    import fcntl

    monkeypatch.setattr(
        fcntl, "flock", lambda *_a, **_k: (_ for _ in ()).throw(OSError("bad lock"))
    )
    with pytest.raises(StorageError):
        with acquire_vault_lock(paths):
            pass
    monkeypatch.undo()

    calls = {"n": 0}

    def _flock(_descriptor: int, _operation: int) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("unlock failed")

    monkeypatch.setattr(fcntl, "flock", _flock)
    with acquire_vault_lock(paths):
        pass


def test_atomic_writes_plain_string_paths(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)

    target = paths.vault_path.parent / "file.bin"
    atomic_write_file(str(target), b"data")
    assert target.read_bytes() == b"data"

    backup = paths.backup_dir / "backup.mkbackup"
    atomic_write_backup(str(backup), b"backup")
    assert backup.read_bytes() == b"backup"

    assert read_bounded(str(target), 10) == b"data"


def test_vault_write_failure_removes_missing_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)

    monkeypatch.setattr(storage_module, "_write_temporary", lambda *_a, **_k: None)
    monkeypatch.setattr(
        storage_module.os, "replace", lambda *_a, **_k: (_ for _ in ()).throw(OSError("no"))
    )
    with pytest.raises(StorageError):
        atomic_write_vault(paths, b"payload")


def test_backup_write_failure_removes_missing_temporary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "backups" / "x.mkbackup"
    monkeypatch.setattr(storage_module, "_write_temporary", lambda *_a, **_k: None)
    monkeypatch.setattr(
        storage_module.os, "replace", lambda *_a, **_k: (_ for _ in ()).throw(OSError("no"))
    )
    with pytest.raises(StorageError):
        atomic_write_backup(target, b"payload")


def test_cleanup_missing_directories_and_io_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    assert cleanup_temporary_files(paths) == []

    ensure_vault_directories(paths)
    monkeypatch.setattr(
        Path, "iterdir", lambda _self: (_ for _ in ()).throw(OSError("no read"))
    )
    with pytest.raises(StorageError):
        cleanup_temporary_files(paths)
    monkeypatch.undo()

    leftover = paths.vault_path.parent / ".vault.tmp.0123456789abcdef"
    leftover.write_bytes(b"x")
    monkeypatch.setattr(
        Path, "unlink", lambda _self, **_kwargs: (_ for _ in ()).throw(OSError("no unlink"))
    )
    with pytest.raises(StorageError):
        cleanup_temporary_files(paths)


def test_permission_stat_and_fix_failures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)
    paths.vault_path.write_bytes(b"x")

    monkeypatch.setattr(
        Path, "stat", lambda _self, **_kwargs: (_ for _ in ()).throw(OSError("no stat"))
    )
    with pytest.raises(StorageError):
        permission_warnings(paths)
    monkeypatch.undo()

    monkeypatch.setattr(
        storage_module.os, "chmod", lambda *_a, **_k: (_ for _ in ()).throw(OSError("no"))
    )
    with pytest.raises(StorageError):
        fix_permissions(str(paths.vault_path))
