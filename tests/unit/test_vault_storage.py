"""T019: XDG paths, permissions, locking, atomic writes, and recovery helpers."""

from __future__ import annotations

import os
import stat
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.errors import CODE_VAULT_IN_USE, StorageError
from masterkey.vault import storage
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
    preserve_pre_restore,
    read_bounded,
    recovery_candidates,
    retain_pre_migration,
)


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _paths(root: Path) -> VaultPaths:
    return VaultPaths.from_environment(
        data_home=root / "data",
        state_home=root / "state",
    )


def test_paths_resolve_from_explicit_xdg_roots() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = _paths(root)
        data = root / "data" / "masterkey"
        state = root / "state" / "masterkey"
        assert paths.vault_path == data / "vault.mkvault"
        assert paths.prior_copy_path == data / "vault.mkvault.bak"
        assert paths.backup_dir == data / "backups"
        assert paths.marker_path == state / "last-seen.json"
        assert paths.lock_path == data / "vault.lock"
        assert paths.pre_restore_path == data / "vault.mkvault.pre-restore"
        assert paths.pre_migration_template == str(data / "vault.mkvault.pre-migration-v{N}")


def test_paths_use_xdg_environment_and_home_fallbacks() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        data_home = root / "xdg-data"
        state_home = root / "xdg-state"
        with patch.dict(
            os.environ,
            {"XDG_DATA_HOME": str(data_home), "XDG_STATE_HOME": str(state_home)},
        ):
            paths = VaultPaths.from_environment()
            assert paths.vault_path == data_home / "masterkey" / "vault.mkvault"
            assert paths.marker_path == state_home / "masterkey" / "last-seen.json"
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in {"XDG_DATA_HOME", "XDG_STATE_HOME"}
        }
        with (
            patch.dict(os.environ, environment, clear=True),
            patch.object(Path, "home", return_value=root),
        ):
            paths = VaultPaths.from_environment()
            assert paths.vault_path == root / ".local/share/masterkey/vault.mkvault"
            assert paths.marker_path == root / ".local/state/masterkey/last-seen.json"


def test_private_directories_are_created_with_0700() -> None:
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "a" / "b" / "c"
        ensure_private_directory(target)
        assert target.is_dir()
        assert _mode(target) == 0o700
        assert _mode(target.parent) == 0o700


def test_vault_directories_include_backup_and_marker_roots() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        assert paths.vault_path.parent.is_dir()
        assert paths.backup_dir.is_dir()
        assert paths.marker_path.parent.is_dir()
        assert _mode(paths.vault_path.parent) == 0o700
        assert _mode(paths.backup_dir) == 0o700


def test_exclusive_advisory_lock_rejects_contention() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        with acquire_vault_lock(paths):
            assert paths.lock_path.is_file()
            assert _mode(paths.lock_path) == 0o600
            with pytest.raises(StorageError) as caught, acquire_vault_lock(paths):
                pass
            assert caught.value.code == CODE_VAULT_IN_USE
        with acquire_vault_lock(paths):
            pass


def test_atomic_vault_write_retains_prior_copy_and_temp_cleanup() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        atomic_write_vault(paths, b"first")
        assert paths.vault_path.read_bytes() == b"first"
        assert not paths.prior_copy_path.exists()
        assert _mode(paths.vault_path) == 0o600
        atomic_write_vault(paths, b"second")
        assert paths.vault_path.read_bytes() == b"second"
        assert paths.prior_copy_path.read_bytes() == b"first"
        assert _mode(paths.prior_copy_path) == 0o600
        leftovers = [
            entry.name for entry in paths.vault_path.parent.iterdir() if ".tmp." in entry.name
        ]
        assert leftovers == []


def test_temp_name_uses_sixteen_hex_characters() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        generated = storage._random_temp_name(root, ".vault.tmp.")
        assert generated.name.startswith(".vault.tmp.")
        suffix = generated.name.removeprefix(".vault.tmp.")
        assert len(suffix) == 16
        assert all(char in "0123456789abcdef" for char in suffix)


def test_failed_atomic_write_leaves_previous_vault_intact_and_no_temp() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        atomic_write_vault(paths, b"first")
        with (
            patch("masterkey.vault.storage.os.replace", side_effect=OSError("boom")),
            pytest.raises(StorageError),
        ):
            atomic_write_vault(paths, b"second")
        assert paths.vault_path.read_bytes() == b"first"
        leftovers = [
            entry.name for entry in paths.vault_path.parent.iterdir() if ".tmp." in entry.name
        ]
        assert leftovers == []


def test_backup_write_is_private_and_atomic() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "backups" / "abc.mkbackup"
        atomic_write_backup(path, b"backup")
        assert path.read_bytes() == b"backup"
        assert _mode(path) == 0o600
        assert _mode(path.parent) == 0o700
        atomic_write_backup(path, b"backup-2")
        assert path.read_bytes() == b"backup-2"
        assert [entry.name for entry in path.parent.iterdir() if ".tmp." in entry.name] == []


def test_arbitrary_file_write_requires_existing_directory() -> None:
    with tempfile.TemporaryDirectory() as directory:
        target = Path(directory) / "plain"
        atomic_write_file(target, b"data")
        assert target.read_bytes() == b"data"
        assert _mode(target) == 0o600
        with pytest.raises(StorageError):
            atomic_write_file(Path(directory) / "missing" / "plain", b"data")
        with pytest.raises(TypeError):
            atomic_write_file(target, "text")  # type: ignore[arg-type]


def test_atomic_write_file_fsyncs_file_and_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """atomic_write_file fsyncs the temporary file and its parent directory (L-02)."""
    target = tmp_path / "artifact"
    fsynced: list[int] = []
    real_fsync = os.fsync

    def spy_fsync(fd: int) -> None:
        fsynced.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", spy_fsync)
    atomic_write_file(target, b"data")
    assert target.read_bytes() == b"data"
    # At least one fsync on the temporary file and one on its parent directory.
    assert len(fsynced) >= 2


def test_read_bounded_rejects_oversized_and_missing_files() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "artifact"
        path.write_bytes(b"12345")
        assert read_bounded(path, 5) == b"12345"
        with pytest.raises(StorageError):
            read_bounded(path, 4)
        with pytest.raises(StorageError):
            read_bounded(Path(directory) / "absent", 4)


def test_temporary_cleanup_removes_only_documented_names() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        removable = [
            paths.vault_path.parent / ".vault.tmp.0123456789abcdef",
            paths.backup_dir / ".mkbackup.tmp.fedcba9876543210",
        ]
        kept = [
            paths.vault_path.parent / "vault.mkvault.bak",
            paths.vault_path.parent / ".vault.tmp.nothex",
            paths.backup_dir / "notes.txt",
        ]
        for item in removable + kept:
            item.write_bytes(b"x")
        removed = cleanup_temporary_files(paths)
        assert set(removed) == set(removable)
        assert all(item.exists() for item in kept)


def test_preserve_and_pre_migration_copies_are_exact() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        atomic_write_vault(paths, b"current")
        preserve_pre_restore(paths)
        assert paths.pre_restore_path.read_bytes() == b"current"
        assert _mode(paths.pre_restore_path) == 0o600
        destination = retain_pre_migration(paths, 1)
        assert destination == Path(paths.pre_migration_template.format(N=1))
        assert destination.read_bytes() == b"current"
        assert _mode(destination) == 0o600
        with pytest.raises(ValueError):
            retain_pre_migration(paths, -1)
        with pytest.raises(StorageError):
            preserve_pre_restore(_paths(Path(directory) / "empty"))


def test_recovery_candidates_order_and_missing_copies() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        assert recovery_candidates(paths) == ()
        paths.prior_copy_path.write_bytes(b"prior")
        assert recovery_candidates(paths) == (paths.prior_copy_path,)
        paths.pre_restore_path.write_bytes(b"pre")
        assert recovery_candidates(paths) == (
            paths.pre_restore_path,
            paths.prior_copy_path,
        )


def test_permission_warnings_and_explicit_fix() -> None:
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        atomic_write_vault(paths, b"vault")
        assert permission_warnings(paths) == ()
        os.chmod(paths.vault_path, 0o644)
        assert permission_warnings(paths) == (paths.vault_path,)
        fix_permissions(paths.vault_path)
        assert _mode(paths.vault_path) == 0o600
        assert permission_warnings(paths) == ()

    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        ensure_vault_directories(paths)
        os.chmod(paths.backup_dir, 0o755)  # noqa: S103 - intentional permissive mode under test
        assert paths.backup_dir in permission_warnings(paths)
        fix_permissions(paths.backup_dir)
        assert _mode(paths.backup_dir) == 0o700


def test_wrong_types_are_rejected() -> None:
    with pytest.raises(TypeError), acquire_vault_lock(object()):  # type: ignore[arg-type]
        pass
    with tempfile.TemporaryDirectory() as directory:
        paths = _paths(Path(directory))
        with pytest.raises(TypeError):
            atomic_write_vault(object(), b"data")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            atomic_write_vault(paths, "data")  # type: ignore[arg-type]
