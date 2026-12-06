from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from masterkey.errors import StorageError, VaultContentError
from masterkey.vault.storage import (
    VaultPaths,
    atomic_write_backup,
    atomic_write_file,
    cleanup_temporary_files,
    ensure_vault_directories,
    fix_permissions,
    permission_warnings,
    preserve_pre_restore,
    read_bounded,
    recovery_candidates,
    retain_pre_migration,
)


def _paths(root: Path) -> VaultPaths:
    return VaultPaths.from_environment(data_home=root / "data", state_home=root / "state")


def test_read_bounded_and_atomic_file_and_backup(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)
    p = paths.vault_path.parent / "x.bin"
    atomic_write_file(p, b"hello")
    assert p.read_bytes() == b"hello"
    assert stat.S_IMODE(p.stat().st_mode) == 0o600

    assert read_bounded(p, 10) == b"hello"
    with pytest.raises(StorageError):
        read_bounded(p, 4)
    with pytest.raises(StorageError):
        read_bounded(paths.vault_path.parent / "missing.bin", 10)

    b = paths.backup_dir / "a.mkbackup"
    atomic_write_backup(b, b"backup")
    assert b.read_bytes() == b"backup"
    assert stat.S_IMODE(b.stat().st_mode) == 0o600

    with pytest.raises(TypeError):
        atomic_write_file(p, "nope")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        atomic_write_backup(b, "nope")  # type: ignore[arg-type]


def test_cleanup_recovery_and_preserve_helpers(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)
    # create temp leftovers and a normal file
    tmp = paths.vault_path.parent / ".vault.tmp.0123456789abcdef"
    tmp.write_bytes(b"x")
    normal = paths.vault_path.parent / "keep.txt"
    normal.write_bytes(b"k")
    removed = cleanup_temporary_files(paths)
    assert tmp in removed
    assert not tmp.exists()
    assert normal.exists()

    # preserve/retain operate on current vault
    paths.vault_path.write_bytes(b"current")
    preserve_pre_restore(paths)
    assert paths.pre_restore_path.exists()
    assert paths.pre_restore_path.read_bytes() == b"current"
    mig = retain_pre_migration(paths, 2)
    assert mig.exists()
    assert mig.read_bytes() == b"current"

    cands = recovery_candidates(paths)
    assert paths.pre_restore_path in cands
    assert paths.prior_copy_path not in cands  # not created

    paths2 = _paths(tmp_path / "other")
    ensure_vault_directories(paths2)
    with pytest.raises(StorageError):
        preserve_pre_restore(paths2)
    paths3 = _paths(tmp_path / "other2")
    ensure_vault_directories(paths3)
    with pytest.raises(StorageError):
        retain_pre_migration(paths3, 3)


def test_permission_warnings_and_fix(tmp_path: Path) -> None:
    paths = _paths(tmp_path)
    ensure_vault_directories(paths)
    # make a known candidate lax
    paths.vault_path.write_bytes(b"x")
    os.chmod(paths.vault_path, 0o644)
    warnings = permission_warnings(paths)
    assert paths.vault_path in warnings
    fix_permissions(paths.vault_path)
    assert stat.S_IMODE(paths.vault_path.stat().st_mode) == 0o600

    os.chmod(paths.backup_dir, 0o755)  # noqa: S103 - intentional permissive mode under test
    warnings2 = permission_warnings(paths)
    assert paths.backup_dir in warnings2
    fix_permissions(paths.backup_dir)
    assert stat.S_IMODE(paths.backup_dir.stat().st_mode) == 0o700


def test_read_bounded_custom_error_type(tmp_path: Path) -> None:
    p = tmp_path / "f.bin"
    p.write_bytes(b"abcdef")
    with pytest.raises(VaultContentError):
        read_bounded(p, 2, error_type=VaultContentError)
