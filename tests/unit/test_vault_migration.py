"""T023: version registry, explicit migration planning, and downgrade refusal."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from unittest.mock import patch

import pytest

from masterkey.errors import (
    CODE_MIGRATION_DOWNGRADE,
    StorageError,
    UnsupportedVersionError,
)
from masterkey.vault import migration
from masterkey.vault.migration import (
    TEST_ONLY_LEGACY_VERSIONS,
    MigrationPlan,
    plan_migration,
)
from tests.support import require_argon2


def _write(directory: str, version: object) -> Path:
    path = Path(directory) / "artifact"
    path.write_bytes(json.dumps({"envelope_version": version}).encode())
    return path


def test_v1_vault_and_backup_are_validated_without_rewrite() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = _write(directory, 1)
        vault_plan = plan_migration(path, artifact_kind="vault")
        assert vault_plan == MigrationPlan(
            artifact_kind="vault",
            from_version=1,
            to_version=1,
            requires_confirmation=False,
        )
        backup_plan = plan_migration(path, artifact_kind="backup")
        assert backup_plan == MigrationPlan(
            artifact_kind="backup",
            from_version=1,
            to_version=1,
            requires_confirmation=False,
        )


def test_unknown_versions_and_malformed_artifacts_are_refused() -> None:
    with tempfile.TemporaryDirectory() as directory:
        for version in (2, 0, -1, "1", True, None):
            with pytest.raises(UnsupportedVersionError):
                plan_migration(_write(directory, version), artifact_kind="vault")
        malformed = Path(directory) / "malformed"
        for data in (b"", b"[]", b"not json"):
            malformed.write_bytes(data)
            with pytest.raises(UnsupportedVersionError):
                plan_migration(malformed, artifact_kind="vault")


def test_missing_file_and_bad_kind_are_refused() -> None:
    with tempfile.TemporaryDirectory() as directory:
        with pytest.raises(StorageError):
            plan_migration(Path(directory) / "absent", artifact_kind="vault")
        with pytest.raises(ValueError):
            plan_migration(_write(directory, 1), artifact_kind="other")  # type: ignore[arg-type]


def test_downgrade_is_refused_with_a_stable_code() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = _write(directory, 2)
        with (
            patch.dict(
                migration._MIGRATIONS,
                {("vault", 2): 1},
                clear=False,
            ),
            pytest.raises(UnsupportedVersionError) as caught,
        ):
            plan_migration(path, artifact_kind="vault")
        assert caught.value.code == CODE_MIGRATION_DOWNGRADE


def test_oversized_version_probe_is_refused() -> None:
    with tempfile.TemporaryDirectory() as directory:
        path = _write(directory, 1)
        with (
            patch("masterkey.vault.migration.VAULT_MAX_FILE_BYTES", 4),
            pytest.raises(UnsupportedVersionError),
        ):
            plan_migration(path, artifact_kind="vault")


def test_no_test_only_legacy_format_is_accepted() -> None:
    assert frozenset() == TEST_ONLY_LEGACY_VERSIONS


def test_migrate_vault_reads_v1_without_rewriting() -> None:
    require_argon2()
    from masterkey.keyfile.service import create_keyfile
    from masterkey.secrets import Passphrase
    from masterkey.vault.service import VaultSession
    from masterkey.vault.storage import VaultPaths

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = VaultPaths.from_environment(data_home=root / "data", state_home=root / "state")
        passphrase = Passphrase.from_text("synthetic passphrase")
        keyfile = create_keyfile(passphrase, root / "synthetic.keyfile")
        session = VaultSession.create(paths, keyfile, passphrase)
        original = paths.vault_path.read_bytes()
        workspace = migration.migrate_vault(paths, keyfile, passphrase, confirmed=True)
        assert workspace.vault_id == session.content.vault_id
        assert paths.vault_path.read_bytes() == original
        assert not list(paths.vault_path.parent.glob("vault.mkvault.pre-migration-v*"))
        session.lock()
